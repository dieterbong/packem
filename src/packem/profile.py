"""PACKeM roles and processing: the message flow of docs/packem/packem_overview.txt.

TargetCM          build_kek_evidence()    -> Evidence(KEK)
ExportingOperator  verify_kek_evidence()   -> KekInfo (KEK SPKI, identifier)
SourceCM          generate()              -> PACKeM(Key, Evidence(Key))
ImportingOperator  examine() without KEK   -> report (Evidence(Key) is visible)
TargetCM          examine()/verify() with KEK -> decrypted OneAsymmetricKey + derived attributes

Format rules (what makes a PACKeM message valid) are separated from policy
(what a particular Relying Party additionally requires). The verifier
enforces only format rules unless a Policy says otherwise.
"""

import datetime as dt
import re
from dataclasses import dataclass, field

from cryptography import x509

from packem import artifact, evidence, kem, keys, oids
from packem.errors import BindingError, DecryptionError, EvidenceError, FormatError, PackemError, PolicyError
from packem.evidence import Claim, Element, Signer

P = oids.ID_EVIDENCE_CLAIM_PLATFORM_BY_NAME
K = oids.ID_EVIDENCE_CLAIM_KEY_BY_NAME
CAP = oids.ID_EVIDENCE_KEY_CAPABILITY_BY_NAME
CAP_NAME = {v: k for k, v in CAP.items()}
P_NAME = {v: k for k, v in P.items()}
K_NAME = {v: k for k, v in K.items()}

DEFAULT_PURPOSES = ("sign",)

#: PKCS#11 attribute for each key capability (draft §5.2.6 Table 3).
CAPABILITY_TO_PKCS11 = {
    "encrypt": "CKA_ENCRYPT", "decrypt": "CKA_DECRYPT", "wrap": "CKA_WRAP", "unwrap": "CKA_UNWRAP",
    "sign": "CKA_SIGN", "sign-recover": "CKA_SIGN_RECOVER", "verify": "CKA_VERIFY",
    "verify-recover": "CKA_VERIFY_RECOVER", "derive": "CKA_DERIVE", "decapsulate": "CKA_DECAPSULATE",
    "encapsulate": "CKA_ENCAPSULATE",
}


def _purpose_names(oid_list: list[str]) -> list[str]:
    return [CAP_NAME.get(o, o) for o in oid_list]


def _key_element(identifier: str, spki: bytes, purposes, extra: dict | None) -> Element:
    # The Evidence draft (§5.2) requires an identifier in every key element: generated
    # Evidence always has one, although the PACKeM verifier does not require it.
    if not identifier:
        raise FormatError("a key identifier is required (draft-ietf-rats-pkix-key-attestation §5.2)")
    bad = [p for p in purposes if p not in CAP]
    if bad:
        raise FormatError(f"unknown key purposes: {', '.join(bad)}")
    claims = [Claim(K["identifier"], identifier), Claim(K["spki"], spki),
              Claim(K["purpose"], [CAP[p] for p in purposes])]
    for name, value in (extra or {}).items():
        if name not in K or name in ("identifier", "spki", "purpose"):
            raise FormatError(f"unsupported key claim {name!r}")
        if name == "expiry" and isinstance(value, str):  # from JSON
            value = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
        claims.append(Claim(K[name], value))
    return Element(oids.ID_EVIDENCE_ELEMENT_KEY, claims)


def _platform_element(platform: dict | None) -> Element | None:
    if not platform:
        return None
    unknown = [n for n in platform if n not in P]
    if unknown:
        raise FormatError(f"unknown platform claims: {', '.join(unknown)}")
    return Element(oids.ID_EVIDENCE_ELEMENT_PLATFORM, [Claim(P[n], v) for n, v in platform.items()])


def _transaction_element(nonce: bytes | None, timestamp: dt.datetime | None) -> Element | None:
    claims = []
    if nonce:
        claims.append(Claim(evidence.CLAIM_NONCE, nonce))
    if timestamp is not None:
        claims.append(Claim(evidence.CLAIM_TIMESTAMP, timestamp))
    return Element(oids.ID_EVIDENCE_ELEMENT_TRANSACTION, claims) if claims else None


def _build(elements: list[Element | None], signers, intermediates) -> bytes:
    return evidence.build_evidence([e for e in elements if e is not None], signers, intermediates)


# --------------------------------------------------------------------------
# TargetCM: Evidence(KEK)
# --------------------------------------------------------------------------


def build_kek_evidence(
    kek_public_key,
    kek_identifier: str,
    signer: Signer,
    intermediates: list[x509.Certificate] = (),
    platform: dict | None = None,
    nonce: bytes | None = None,
    timestamp: dt.datetime | None = None,
    protection: dict | None = None,
    purposes: tuple[str, ...] | None = None,
) -> bytes:
    """Evidence(KEK): one key element describing the import KEK.

    The purpose is the single one that fits the KEK algorithm (kek_purpose()); `purposes`
    overrides it, for tests only. By default the KEK is reported bound to the TargetCM
    (device-bound=true), as the spec's Security Considerations recommend.
    """
    kem.kem_for_public_key(kek_public_key)  # must be a supported KEM key
    if protection is None:
        protection = {"sensitive": True, "device-bound": True}
    if purposes is None:
        purposes = (kek_purpose(kek_public_key),)
    key = _key_element(kek_identifier, keys.spki_der(kek_public_key), purposes, protection)
    return _build([_transaction_element(nonce, timestamp), _platform_element(platform), key],
                  [signer], intermediates)


# --------------------------------------------------------------------------
# ExportingOperator / SourceCM: verify Evidence(KEK)
# --------------------------------------------------------------------------


@dataclass
class KekInfo:
    identifiers: list[str]
    spki: bytes
    public_key: object
    kem: kem.KemAlgorithm
    evidence: evidence.VerifiedEvidence
    device_bound: bool | None = None  # the device-bound claim (None when absent)
    platform: dict = field(default_factory=dict)  # Target CM platform claims ({} when absent)

    @property
    def recipient(self) -> artifact.Recipient:
        return artifact.Recipient.from_public_key(self.public_key)


def kek_purpose(public_key) -> str:
    """The only purpose a KEK may have: decapsulate for a KEM key, unwrap otherwise."""
    try:
        kem.kem_for_public_key(public_key)
        return "decapsulate"
    except FormatError:
        return "unwrap"


def verify_kek_evidence(
    der: bytes,
    trust_anchors: list[x509.Certificate],
    extra_certificates: list[x509.Certificate] = (),
    at: dt.datetime | None = None,
    expected_nonce: bytes | None = None,
    accepted_signature_algorithms: frozenset[str] = keys.SUPPORTED_SIGNATURE_ALGORITHMS,
    require_device_bound: bool = False,
    require_platform: bool = False,
    expected_identifier: str | None = None,
) -> KekInfo:
    """Verify Evidence(KEK) and extract the KEK. Raises EvidenceError/PolicyError.

    require_device_bound: policy of the ExportingOperator. The spec says it SHOULD ensure
    the KEK is reported bound to the TargetCM (device-bound=true).
    require_platform: policy; Evidence(KEK) SHOULD have a platform element so the
    ExportingOperator can check that the TargetCM is the correct one. Deciding from
    its claims is local policy (out of scope of the spec), left to the caller.
    expected_identifier: UUID_KEK, when known. The spec says an identifier claim, if
    present, MUST be UUID_KEK; this can only be checked against a known value.
    """
    # PACKeM does not require the identifier claim (UUID_KEK), unlike the draft's §5.2.
    ve = evidence.verify_evidence(der, trust_anchors, extra_certificates, at, accepted_signature_algorithms,
                                  require_key_identifier=False)
    ev = ve.evidence
    if len(ev.key_elements) != 1:
        raise EvidenceError(f"Evidence(KEK) must describe exactly one key (found {len(ev.key_elements)})")
    key = ev.key_elements[0]
    spki = key.value(K["spki"])
    if spki is None:
        raise EvidenceError("Evidence(KEK) key element has no spki claim")
    public_key = keys.load_public_key(spki)
    expected = kek_purpose(public_key)
    purposes = _purpose_names(key.value(K["purpose"]) or [])
    if purposes != [expected]:
        raise EvidenceError(f"Evidence(KEK) key purpose must be exactly {expected} for this KEK algorithm "
                            f"(found: {', '.join(purposes) or 'none'})")
    if key.value(K["extractable"]) is True:
        raise EvidenceError("Evidence(KEK) reports the KEK as extractable")
    if key.value(K["sensitive"]) is False:
        raise EvidenceError("Evidence(KEK) reports the KEK as not sensitive (sensitive, if present, must be true)")
    kek_ids = key.values(K["identifier"])
    if expected_identifier is not None and kek_ids and expected_identifier not in kek_ids:
        raise EvidenceError(f"Evidence(KEK) identifier {', '.join(kek_ids)} is not UUID_KEK {expected_identifier}")
    if expected_nonce is not None:
        nonce = ev.transaction.value(evidence.CLAIM_NONCE) if ev.transaction else None
        if nonce != expected_nonce:
            raise PolicyError("Evidence(KEK) nonce does not match the expected nonce")
    device_bound = key.value(K["device-bound"])
    if require_device_bound and device_bound is not True:
        raise PolicyError("Evidence(KEK) does not report the KEK as bound to the TargetCM (device-bound=true)")
    platform = {P_NAME.get(c.type, c.type): c.value for c in ev.platform.claims} if ev.platform else {}
    if require_platform and not platform:
        raise PolicyError("Evidence(KEK) has no platform element describing the TargetCM")
    return KekInfo(key.values(K["identifier"]), spki, public_key, kem.kem_for_public_key(public_key), ve,
                   device_bound, platform)


# --------------------------------------------------------------------------
# SourceCM: GeneratePACKeM(UUID_KeyS, Evidence(KEK))
# --------------------------------------------------------------------------


def build_key_evidence(
    one_asymmetric_key: bytes,
    key_identifier: str,
    signer: Signer,
    intermediates: list[x509.Certificate] = (),
    platform: dict | None = None,
    purposes: tuple[str, ...] = DEFAULT_PURPOSES,
    nonce: bytes | None = None,
    timestamp: dt.datetime | None = None,
    key_claims: dict | None = None,
) -> bytes:
    """Evidence(Key): one key element describing the migrating key, optional platform/transaction.

    key_identifier (UUID_KeyS) is required, as the Evidence draft requires it.
    """
    key = _key_element(key_identifier, keys.spki_from_pkcs8(one_asymmetric_key), purposes, key_claims)
    return _build([_transaction_element(nonce, timestamp), _platform_element(platform), key],
                  [signer], intermediates)


def generate(
    one_asymmetric_key: bytes,
    key_identifier: str,
    signer: Signer,
    recipient: artifact.Recipient,
    intermediates: list[x509.Certificate] = (),
    platform: dict | None = None,
    purposes: tuple[str, ...] = DEFAULT_PURPOSES,
    nonce: bytes | None = None,
    timestamp: dt.datetime | None = None,
    key_claims: dict | None = None,
) -> bytes:
    """Produce a PACKeM message (DER)."""
    kem_oid = kem.kem_for_public_key(recipient.public_key).oid
    algorithm_profile = artifact.profile_for_kem(kem_oid)
    if algorithm_profile is None:
        raise FormatError(f"the KEK algorithm {oids.name_of(kem_oid)} belongs to no supported algorithm profile "
                          f"({', '.join(p.name for p in artifact.ALGORITHM_PROFILES)})")
    if (key_claims or {}).get("device-bound") is True:
        raise FormatError("a migrating key cannot be reported device-bound=true")
    artifact.check_security_strength(algorithm_profile, keys.spki_from_pkcs8(one_asymmetric_key))
    ev = build_key_evidence(one_asymmetric_key, key_identifier, signer, intermediates, platform,
                            purposes, nonce, timestamp, key_claims)
    return artifact.build_artifact(one_asymmetric_key, ev, recipient,
                                   content_encryption=algorithm_profile.content_encryption,
                                   kdf=algorithm_profile.kdf, wrap=algorithm_profile.wrap)


# --------------------------------------------------------------------------
# ImportingOperator / TargetCM: verify and report
# --------------------------------------------------------------------------


@dataclass
class Policy:
    """Optional Relying Party requirements on top of the format rules."""

    expected_nonce: bytes | None = None
    require_nonce: bool = False
    min_fips_level: int | None = None
    require_fips_boot: bool = False
    # Common Criteria claims about compliance (draft §5.1.5). Any of the ccscheme /
    # ccrequirement / cceallevel criteria also requires ccboot=true, since the draft
    # says those claims have no meaning otherwise.
    require_cc_boot: bool = False
    accepted_cc_schemes: frozenset[str] | None = None
    accepted_cc_requirements: frozenset[str] | None = None
    min_cc_eal_level: int | None = None
    required_platform_claims: tuple[str, ...] = ()
    allowed_purposes: frozenset[str] | None = None
    # Spec "Derivation of Key Attributes" leaves expiry enforcement to the CM; rejecting an expired
    # Migrating Key here is an opt-in policy of whoever runs the verifier, using the verifier's clock.
    reject_expired: bool = False
    # Spec "Recipient Information": ukm SHOULD be absent. Always reported; rejected only with this opt-in policy.
    reject_ukm: bool = False
    # Expected source (spec "Inspection", step 5): the key and Source CM agreed with the
    # Exporting Operator. expected_platform maps platform claim names to expected values.
    expected_key_spki: bytes | None = None
    expected_platform: dict | None = None
    # UUID_KeyS, when known: the spec says an identifier claim, if present, MUST be UUID_KeyS.
    expected_key_identifier: str | None = None
    accepted_signature_algorithms: frozenset[str] = keys.SUPPORTED_SIGNATURE_ALGORITHMS


@dataclass
class Check:
    name: str
    ok: bool
    detail: str = ""


@dataclass
class Report:
    checks: list[Check] = field(default_factory=list)
    error: PackemError | None = None
    view: artifact.ArtifactView | None = None
    parsed_evidence: evidence.ParsedEvidence | None = None
    verified_evidence: evidence.VerifiedEvidence | None = None
    one_asymmetric_key: bytes | None = None
    algorithm_profile: artifact.AlgorithmProfile | None = None

    @property
    def valid(self) -> bool:
        return self.error is None

    @property
    def decrypted(self) -> bool:
        return self.one_asymmetric_key is not None

    @property
    def key_element(self) -> Element | None:
        ev = self.parsed_evidence
        return ev.key_elements[0] if ev and len(ev.key_elements) == 1 else None

    @property
    def key_identifiers(self) -> list[str]:
        return self.key_element.values(K["identifier"]) if self.key_element else []

    @property
    def key_spki(self) -> bytes | None:
        return self.key_element.value(K["spki"]) if self.key_element else None

    @property
    def purposes(self) -> list[str]:
        return _purpose_names(self.key_element.value(K["purpose"]) or []) if self.key_element else []

    @property
    def platform(self) -> dict:
        p = self.parsed_evidence.platform if self.parsed_evidence else None
        return {P_NAME.get(c.type, c.type): c.value for c in p.claims} if p else {}

    def derived_attributes(self) -> dict[str, object]:
        """Attributes a TargetCM derives from Evidence(Key) when creating the imported key (informative)."""
        el = self.key_element
        if el is None:
            return {}
        # UUID_KeyT is assigned by the TargetCM at ingestion; the identifier claim
        # (UUID_KeyS) is provenance only and is not carried over.
        attrs: dict[str, object] = {"key type": oids.name_of(keys.spki_algorithm(self.key_spki))}
        purposes = set(self.purposes)
        for cap, cka in CAPABILITY_TO_PKCS11.items():
            attrs[cka] = cap in purposes
        # sensitive / extractable: MUST NOT be less restrictive than reported. These are the
        # reported values; a TargetCM may apply stricter ones (sensitive=true, extractable=false).
        for name in ("sensitive", "extractable"):
            v = el.value(K[name])
            if v is not None:
                attrs[f"CKA_{name.upper()}"] = v
        # expiry: carried over, never later. CKA_END_DATE has a granularity of one day,
        # so it is rounded down to the last day that ends no later than the expiry.
        expiry = el.value(K["expiry"])
        if expiry is not None:
            attrs["expiry (carried over)"] = expiry.isoformat()
            attrs["CKA_END_DATE"] = (expiry.astimezone(dt.UTC).date() - dt.timedelta(days=1)).isoformat()
        attrs["CKA_LOCAL"] = False  # imported, not generated on the target
        return attrs

    def _ok(self, name: str, detail: str = "") -> None:
        self.checks.append(Check(name, True, detail))

    def format(self) -> str:
        if not self.valid:
            head = f"PACKeM message INVALID ({type(self.error).__name__}): {self.error}"
        elif self.decrypted:
            head = "PACKeM message VALID (decrypted, key binding verified)"
        else:
            head = "PACKeM message VALID as far as checkable without the KEK (payload not decrypted)"
        out = [head, "", "Checks:"]
        out += [f"  [{'ok' if c.ok else 'FAIL'}] {c.name}" + (f": {c.detail}" if c.detail else "") for c in self.checks]
        if self.view is not None:
            out += ["", artifact.format_artifact(self.view)]
        if self.verified_evidence is not None:
            out += ["", "Attestation:"]
            for s in self.verified_evidence.signers:
                out.append(f"  signer [{s.index}] : {s.certificate.subject.rfc4514_string()} ({oids.name_of(s.algorithm)})")
                for c in s.path[1:]:
                    out.append(f"      issued by : {c.subject.rfc4514_string()}")
            for i, reason in self.verified_evidence.rejected_signatures:
                out.append(f"  signature block [{i}] not accepted: {reason}")
        if self.key_element is not None:
            out += ["", "Migrating key:"]
            out.append(f"  source identifier (UUID_KeyS) : {', '.join(self.key_identifiers) or 'not reported'}")
            out.append("  target identifier (UUID_KeyT) : assigned by the TargetCM at ingestion")
            out.append(f"  algorithm  : {oids.name_of(keys.spki_algorithm(self.key_spki))}")
            out.append(f"  purposes   : {', '.join(self.purposes)}")
            nonce = self.parsed_evidence.transaction.value(evidence.CLAIM_NONCE) if self.parsed_evidence.transaction else None
            out.append(f"  nonce      : {nonce.hex() if nonce else '(none: freshness not established by the message)'}")
            for n, v in self.platform.items():
                out.append(f"  platform {n:<13}: {v}")
            out += ["", "Attributes derived for import (informative):"]
            attrs = self.derived_attributes()
            caps = set(CAPABILITY_TO_PKCS11.values())
            out += [f"  {k:<22}: {v}" for k, v in attrs.items() if k not in caps or v]
            out.append(f"  {'(other capabilities)':<22}: False")
        if self.decrypted:
            out += ["", f"Decrypted OneAsymmetricKey: {len(self.one_asymmetric_key)} bytes"]
        return "\n".join(out)


def examine(
    der: bytes,
    trust_anchors: list[x509.Certificate],
    policy: Policy | None = None,
    kek_private_key=None,
    decapsulate: artifact.Decapsulator | None = None,
    extra_certificates: list[x509.Certificate] = (),
    at: dt.datetime | None = None,
) -> Report:
    """Verify a PACKeM message and report everything found. Never raises PackemError; see Report.error.

    Without kek_private_key/decapsulate only what is visible is checked (ImportingOperator view).
    """
    policy = policy or Policy()
    r = Report()
    step = "structure"
    try:
        r.view = artifact.inspect_artifact(der)
        r.algorithm_profile = artifact.check_packem_framing(r.view)
        detail = ("AuthEnvelopedData, KEMRecipientInfo, id-ct-privateKeyInfo, one Evidence(Key); "
                  f"{r.algorithm_profile.name}")
        ukm = r.view.recipients[0].ukm
        if ukm is not None:  # spec "Recipient Information": ukm SHOULD be absent (reported, not rejected)
            detail += f"; WARNING: ukm present ({len(ukm)} bytes, SHOULD be absent)"
        r._ok("structure", detail)

        step = "Evidence(Key) syntax"
        r.parsed_evidence = evidence.parse_evidence(r.view.evidence_der)
        evidence.check_structure(r.parsed_evidence, require_key_identifier=False)
        r._ok(step)

        step = "Evidence(Key) signature and AK certificate path"
        # PACKeM does not require the identifier claim (UUID_KeyS), unlike the draft's §5.2.
        r.verified_evidence = evidence.verify_evidence(
            r.view.evidence_der, trust_anchors, extra_certificates, at, policy.accepted_signature_algorithms,
            require_key_identifier=False)
        r._ok(step, f"{len(r.verified_evidence.signers)} signer(s)")

        step = "Evidence(Key) requirements"
        ev = r.parsed_evidence
        if len(ev.key_elements) != 1:
            raise EvidenceError(f"Evidence(Key) must describe exactly one key (found {len(ev.key_elements)})")
        for name in ("spki", "purpose"):
            if r.key_element.value(K[name]) is None:
                raise EvidenceError(f"key element has no {name} claim")
        if r.key_element.value(K["device-bound"]) is True:
            raise EvidenceError("a migrating key cannot be reported device-bound=true")
        detail = "one key element with spki, purpose"
        if policy.expected_key_identifier is not None and r.key_identifiers:
            if policy.expected_key_identifier not in r.key_identifiers:
                raise EvidenceError(f"Evidence(Key) identifier {', '.join(r.key_identifiers)} is not UUID_KeyS "
                                    f"{policy.expected_key_identifier}")
            detail += ", identifier = UUID_KeyS"
        r._ok(step, detail)

        step = "security strength"
        r._ok(step, artifact.check_security_strength(r.algorithm_profile, r.key_spki))

        step = "policy"
        _apply_policy(r, policy, at or dt.datetime.now(dt.UTC))

        if kek_private_key is None and decapsulate is None:
            return r

        step = "decryption"
        if kek_private_key is not None:
            # Spec "Ingestion", step 1: the rid must designate this KEK.
            ski = keys.key_identifier(keys.spki_der(kek_private_key.public_key()))
            if r.view.recipients[0].rid != f"subjectKeyIdentifier {ski.hex()}":
                raise DecryptionError("KEMRecipientInfo rid does not designate this KEK")
        r.one_asymmetric_key = artifact.open_artifact(r.view, kek_private_key, decapsulate)
        r._ok(step, "KEM, KDF, key unwrap, AES-GCM (the tag also authenticates Evidence(Key))")

        step = "key binding"
        if keys.spki_from_pkcs8(r.one_asymmetric_key) != r.key_spki:
            r.one_asymmetric_key = None
            raise BindingError("decrypted sensitive key does not match the attested key spki")
        r._ok(step, "public key of decrypted key == Evidence(Key) spki")
    except PackemError as e:
        r.error = e
        r.checks.append(Check(step, False, str(e)))
    return r


_EAL_RE = re.compile(r"EAL([1-7])(?:\+([A-Z]{3}_[A-Z]{3}\.[0-9]+(?:,[A-Z]{3}_[A-Z]{3}\.[0-9]+)*))?")


def parse_eal(value: str) -> tuple[int, tuple[str, ...]]:
    """Parse a cceallevel claim ("EAL4+ALC_FLR.2,AVA_VAN.5") into (4, ("ALC_FLR.2", "AVA_VAN.5"))."""
    m = _EAL_RE.fullmatch(value or "")
    if not m:
        raise PolicyError(f"cceallevel {value!r} does not follow the draft's EAL syntax")
    return int(m.group(1)), tuple(m.group(2).split(",")) if m.group(2) else ()


def _apply_cc_policy(platform: dict, policy: Policy, applied: list[str]) -> None:
    criteria = (policy.accepted_cc_schemes is not None or policy.accepted_cc_requirements is not None
                or policy.min_cc_eal_level is not None)
    if policy.require_cc_boot or criteria:
        if platform.get("ccboot") is not True:
            raise PolicyError("platform is not operating in Common Criteria certified mode (ccboot)")
        applied.append("ccboot")
    if policy.accepted_cc_schemes is not None:
        if platform.get("ccscheme") not in policy.accepted_cc_schemes:
            raise PolicyError(f"platform CC scheme {platform.get('ccscheme')!r} is not accepted by policy")
        applied.append("ccscheme")
    if policy.accepted_cc_requirements is not None:
        if platform.get("ccrequirement") not in policy.accepted_cc_requirements:
            raise PolicyError(f"platform CC requirement {platform.get('ccrequirement')!r} is not accepted by policy")
        applied.append("ccrequirement")
    if policy.min_cc_eal_level is not None:
        if platform.get("cceallevel") is None:
            raise PolicyError("platform reports no cceallevel claim")
        level, _ = parse_eal(platform["cceallevel"])
        if level < policy.min_cc_eal_level:
            raise PolicyError(f"platform CC level {platform['cceallevel']} < required EAL{policy.min_cc_eal_level}")
        applied.append(f"cceallevel>=EAL{policy.min_cc_eal_level}")


def _apply_policy(r: Report, policy: Policy, at: dt.datetime) -> None:
    ev = r.parsed_evidence
    nonce = ev.transaction.value(evidence.CLAIM_NONCE) if ev.transaction else None
    applied = []
    if policy.reject_ukm:
        if r.view.recipients[0].ukm is not None:
            raise PolicyError("KEMRecipientInfo carries a ukm (SHOULD be absent)")
        applied.append("no ukm")
    if policy.require_nonce and nonce is None:
        raise PolicyError("Evidence(Key) has no nonce")
    if policy.expected_nonce is not None:
        if nonce != policy.expected_nonce:
            raise PolicyError("Evidence(Key) nonce does not match the expected nonce (stale or replayed)")
        applied.append("nonce")
    platform = r.platform
    if policy.expected_key_spki is not None:
        if r.key_spki != policy.expected_key_spki:
            raise PolicyError("Evidence(Key) does not describe the expected Migrating Key (spki differs)")
        applied.append("expected key")
    for name, value in (policy.expected_platform or {}).items():
        if platform.get(name) != value:
            raise PolicyError(f"Evidence(Key) does not come from the expected Source CM: "
                              f"{name} is {platform.get(name)!r}, expected {value!r}")
    if policy.expected_platform:
        applied.append("expected source (" + ", ".join(policy.expected_platform) + ")")
    missing = [n for n in policy.required_platform_claims if n not in platform]
    if missing:
        raise PolicyError(f"platform claims missing: {', '.join(missing)}")
    if policy.require_fips_boot:
        if platform.get("fipsboot") is not True:
            raise PolicyError("platform is not booted in FIPS mode")
        applied.append("fipsboot")
    if policy.min_fips_level is not None:
        # The draft: fipslevel has no meaning if fipsboot is absent or false.
        if platform.get("fipsboot") is not True:
            raise PolicyError("platform is not booted in FIPS mode; fipslevel has no meaning")
        if (platform.get("fipslevel") or 0) < policy.min_fips_level:
            raise PolicyError(f"platform FIPS level {platform.get('fipslevel')} < required {policy.min_fips_level}")
        applied.append(f"fipslevel>={policy.min_fips_level}")
    _apply_cc_policy(platform, policy, applied)
    expiry = r.key_element.value(K["expiry"])
    if policy.reject_expired and expiry is not None:
        if expiry <= at:
            raise PolicyError(f"the Migrating Key expired at {expiry.isoformat()}")
        applied.append("not expired")
    if policy.allowed_purposes is not None:
        extra = set(r.purposes) - set(policy.allowed_purposes)
        if extra:
            raise PolicyError(f"key purposes not allowed by policy: {', '.join(sorted(extra))}")
        applied.append("purposes")
    if applied:
        r._ok("policy", ", ".join(applied))


def verify(*args, **kwargs) -> Report:
    """Like examine() but raises the PackemError if the message is not valid."""
    r = examine(*args, **kwargs)
    if r.error is not None:
        raise r.error
    return r
