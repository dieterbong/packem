"""Build, parse, verify and pretty-print Evidence (draft-ietf-rats-pkix-key-attestation)."""

import datetime as dt
from dataclasses import dataclass, field

from asn1crypto import core
from asn1crypto import x509 as ax
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from packem import keys, oids
from packem.asn1 import (
    Certificates,
    Evidence,
    KeyPurposes,
    ReportedClaim,
    ReportedClaims,
    ReportedElement,
    ReportedElements,
    SignatureBlock,
    SignatureBlocks,
    SignerIdentifier,
    SubjectPublicKeyInfo,
    TbsEvidence,
    inner_der,
    present,
)
from packem.errors import EvidenceError, FormatError
from packem.pki import check_attestation_key_certificate, ski_of, validate_path

EVIDENCE_VERSION = 1
PEM_LABEL = "EVIDENCE"

T = oids.ID_EVIDENCE_CLAIM_TRANSACTION
P = oids.ID_EVIDENCE_CLAIM_PLATFORM_BY_NAME
K = oids.ID_EVIDENCE_CLAIM_KEY_BY_NAME

CLAIM_NONCE = oids.ID_EVIDENCE_CLAIM_TRANSACTION_NONCE
CLAIM_TIMESTAMP = oids.ID_EVIDENCE_CLAIM_TRANSACTION_TIMESTAMP
CLAIM_AK_SPKI = oids.ID_EVIDENCE_CLAIM_TRANSACTION_AK_SPKI

# --------------------------------------------------------------------------
# Claim type registry: OID -> (ASN.1 value kind, may repeat within an element)
# --------------------------------------------------------------------------

OCTETS, UTF8, INT, BOOL, TIME, SPKI, PURPOSES = "OCTET STRING", "UTF8String", "INTEGER", "BOOLEAN", \
    "GeneralizedTime", "SubjectPublicKeyInfo", "KeyPurposes"

CLAIM_TYPES: dict[str, tuple[str, bool]] = {
    CLAIM_NONCE: (OCTETS, False),
    CLAIM_TIMESTAMP: (TIME, False),
    CLAIM_AK_SPKI: (SPKI, True),
    P["vendor"]: (UTF8, False),
    P["oemid"]: (OCTETS, False),
    P["hwmodel"]: (OCTETS, False),
    P["hwversion"]: (UTF8, False),
    P["hwserial"]: (UTF8, False),
    P["swname"]: (UTF8, False),
    P["swversion"]: (UTF8, False),
    P["dbgstat"]: (INT, False),
    P["uptime"]: (INT, False),
    P["bootcount"]: (INT, False),
    P["fipsboot"]: (BOOL, False),
    P["fipsver"]: (UTF8, False),
    P["fipslevel"]: (INT, False),
    P["fipsmodule"]: (UTF8, False),
    P["ccmoduleid"]: (UTF8, False),
    P["ccboot"]: (BOOL, False),
    P["ccscheme"]: (UTF8, False),
    P["ccrequirement"]: (UTF8, False),
    P["cceallevel"]: (UTF8, False),
    K["identifier"]: (UTF8, True),
    K["spki"]: (SPKI, False),
    K["extractable"]: (BOOL, False),
    K["sensitive"]: (BOOL, False),
    K["never-extractable"]: (BOOL, False),
    K["local"]: (BOOL, False),
    K["device-bound"]: (BOOL, False),
    K["expiry"]: (TIME, False),
    K["purpose"]: (PURPOSES, False),
}

_ASN1 = {
    OCTETS: core.OctetString,
    UTF8: core.UTF8String,
    INT: core.Integer,
    BOOL: core.Boolean,
    TIME: core.GeneralizedTime,
    PURPOSES: KeyPurposes,
}


def _validate_spki(der: bytes) -> None:
    s = SubjectPublicKeyInfo.load(der, strict=True)
    s["algorithm"]["algorithm"].dotted
    s["subject_public_key"].contents


def encode_claim_value(claim_type: str, value) -> core.Any:
    kind = CLAIM_TYPES.get(claim_type, (None,))[0]
    if kind is None:
        if not isinstance(value, bytes):
            raise FormatError(f"unknown claim type {claim_type}: value must be raw DER bytes")
        return core.Any.load(value)
    if kind == SPKI:
        _validate_spki(value)
        return core.Any.load(value)
    if kind == TIME:
        value = value.astimezone(dt.UTC).replace(microsecond=0)
    return core.Any.load(_ASN1[kind](value).dump())


def decode_claim_value(claim_type: str, value: core.Any):
    der = value.dump()
    kind = CLAIM_TYPES.get(claim_type, (None,))[0]
    try:
        if kind is None:
            return der
        if kind == SPKI:
            _validate_spki(der)
            return der
        if kind == PURPOSES:
            return [o.dotted for o in KeyPurposes.load(der)]
        return _ASN1[kind].load(der).native
    except (ValueError, TypeError) as e:
        raise EvidenceError(f"claim {oids.name_of(claim_type)}: value is not a valid {kind}: {e}") from e


# --------------------------------------------------------------------------
# Data model
# --------------------------------------------------------------------------


@dataclass
class Claim:
    type: str
    value: object

    @property
    def name(self) -> str:
        return oids.name_of(self.type)


@dataclass
class Element:
    type: str
    claims: list[Claim] = field(default_factory=list)

    def values(self, claim_type: str) -> list:
        return [c.value for c in self.claims if c.type == claim_type]

    def value(self, claim_type: str, default=None):
        v = self.values(claim_type)
        return v[0] if v else default


@dataclass
class Signer:
    """An attestation key used to sign Evidence."""

    private_key: object
    certificate: x509.Certificate | None = None
    sid: str = "certificate"  # 'certificate' | 'spki' | 'keyid'

    @property
    def spki(self) -> bytes:
        return keys.spki_der(self.private_key.public_key())


@dataclass
class SignatureInfo:
    algorithm: str
    signature: bytes
    key_id: bytes | None
    spki: bytes | None
    certificate: x509.Certificate | None


@dataclass
class ParsedEvidence:
    der: bytes
    tbs_der: bytes
    version: int
    elements: list[Element]
    signatures: list[SignatureInfo]
    intermediates: list[x509.Certificate]

    def elements_of(self, element_type: str) -> list[Element]:
        return [e for e in self.elements if e.type == element_type]

    @property
    def transaction(self) -> Element | None:
        e = self.elements_of(oids.ID_EVIDENCE_ELEMENT_TRANSACTION)
        return e[0] if e else None

    @property
    def platform(self) -> Element | None:
        e = self.elements_of(oids.ID_EVIDENCE_ELEMENT_PLATFORM)
        return e[0] if e else None

    @property
    def key_elements(self) -> list[Element]:
        return self.elements_of(oids.ID_EVIDENCE_ELEMENT_KEY)


@dataclass
class VerifiedSigner:
    index: int
    algorithm: str
    certificate: x509.Certificate
    spki: bytes
    path: list[x509.Certificate]


@dataclass
class VerifiedEvidence:
    evidence: ParsedEvidence
    signers: list[VerifiedSigner]
    rejected_signatures: list[tuple[int, str]]


# --------------------------------------------------------------------------
# Build
# --------------------------------------------------------------------------


def _encode_tbs(elements: list[Element]) -> TbsEvidence:
    rep = []
    for el in elements:
        if not el.claims:
            raise FormatError(f"element {oids.name_of(el.type)} has no claims")
        claims = ReportedClaims([
            ReportedClaim({"claim_type": c.type, "value": encode_claim_value(c.type, c.value)}) for c in el.claims
        ])
        rep.append(ReportedElement({"element_type": el.type, "claims": claims}))
    return TbsEvidence({"version": EVIDENCE_VERSION, "reported_elements": ReportedElements(rep)})


_DER = Encoding.DER


def _sid(signer: Signer) -> SignerIdentifier:
    if signer.sid == "certificate":
        if signer.certificate is None:
            raise FormatError("sid 'certificate' requires a certificate")
        return SignerIdentifier({"certificate": ax.Certificate.load(signer.certificate.public_bytes(_DER))})
    if signer.sid == "spki":
        return SignerIdentifier({"subject_public_key_info": SubjectPublicKeyInfo.load(signer.spki)})
    if signer.sid == "keyid":
        return SignerIdentifier({"key_id": keys.key_identifier(signer.spki)})
    raise FormatError(f"unknown sid mode {signer.sid!r}")


def build_evidence(
    elements: list[Element],
    signers: list[Signer],
    intermediates: list[x509.Certificate] = (),
    add_ak_spki: bool = True,
) -> bytes:
    """Assemble and sign Evidence (draft §6.2). Returns DER.

    With add_ak_spki, a transaction.ak-spki claim is added for every signer
    (creating the transaction element if needed), as the draft requires.
    """
    if not signers:
        raise FormatError("at least one signer is required")
    elements = [Element(e.type, list(e.claims)) for e in elements]
    if add_ak_spki:
        txn = next((e for e in elements if e.type == oids.ID_EVIDENCE_ELEMENT_TRANSACTION), None)
        if txn is None:
            txn = Element(oids.ID_EVIDENCE_ELEMENT_TRANSACTION)
            elements.insert(0, txn)
        for s in signers:
            txn.claims.append(Claim(CLAIM_AK_SPKI, s.spki))
    tbs = _encode_tbs(elements)
    tbs_der = tbs.dump()
    blocks = []
    for s in signers:
        alg, sig = keys.sign(s.private_key, tbs_der)
        blocks.append(SignatureBlock({
            "sid": _sid(s),
            "signature_algorithm": {"algorithm": alg},
            "signature_value": sig,
        }))
    ev = {"tbs": tbs, "signatures": SignatureBlocks(blocks)}
    if intermediates:
        ev["intermediate_certificates"] = Certificates(
            [ax.Certificate.load(c.public_bytes(_DER)) for c in intermediates]
        )
    return Evidence(ev).dump()


# --------------------------------------------------------------------------
# Parse
# --------------------------------------------------------------------------


def parse_evidence(der: bytes) -> ParsedEvidence:
    """Decode Evidence DER. Signatures are checked over the received TbsEvidence bytes (no re-encoding)."""
    try:
        ev = Evidence.load(der, strict=True)
        tbs = ev["tbs"]
        elements = []
        for re_ in tbs["reported_elements"]:
            claims = [
                Claim(c["claim_type"].dotted, decode_claim_value(c["claim_type"].dotted, c["value"]))
                for c in re_["claims"]
            ]
            elements.append(Element(re_["element_type"].dotted, claims))
        sigs = []
        for b in ev["signatures"]:
            sid = b["sid"]
            if present(b["signature_algorithm"]["parameters"]):
                raise EvidenceError("signature algorithm parameters must be absent")
            cert = None
            if present(sid["certificate"]):
                cert = x509.load_der_x509_certificate(inner_der(sid["certificate"]))
            spki = inner_der(sid["subject_public_key_info"]) if present(sid["subject_public_key_info"]) else None
            sigs.append(SignatureInfo(
                algorithm=b["signature_algorithm"]["algorithm"].dotted,
                signature=b["signature_value"].native,
                key_id=sid["key_id"].native if present(sid["key_id"]) else None,
                spki=spki,
                certificate=cert,
            ))
            if cert is None and spki is None and not present(sid["key_id"]):
                raise EvidenceError("SignerIdentifier has none of keyId, subjectPublicKeyInfo, certificate")
        inter = []
        if present(ev["intermediate_certificates"]):
            inter = [x509.load_der_x509_certificate(c.dump()) for c in ev["intermediate_certificates"].untag()]
        if not sigs:
            raise EvidenceError("Evidence has no SignatureBlock")
        if not elements:
            raise EvidenceError("Evidence has no reported elements")
        return ParsedEvidence(der, tbs.dump(), tbs["version"].native, elements, sigs, inter)
    except EvidenceError:
        raise
    except (ValueError, TypeError, KeyError) as e:
        raise EvidenceError(f"malformed Evidence: {e}") from e


# --------------------------------------------------------------------------
# Verify
# --------------------------------------------------------------------------


def check_structure(ev: ParsedEvidence, require_key_identifier: bool = True) -> None:
    """Element/claim rules from the draft (§5, §5.1–§5.3).

    require_key_identifier=False relaxes the draft's §5.2 rule that every key element
    reports an identifier claim. The PACKeM verifier uses it: PACKeM does not depend on
    the identifier, although the sample code always generates one.
    """
    if ev.version != EVIDENCE_VERSION:
        raise EvidenceError(f"unsupported TbsEvidence.version {ev.version}")
    for et, label in [(oids.ID_EVIDENCE_ELEMENT_TRANSACTION, "transaction"), (oids.ID_EVIDENCE_ELEMENT_PLATFORM, "platform")]:
        if len(ev.elements_of(et)) > 1:
            raise EvidenceError(f"more than one {label} element")
    for el in ev.elements:
        if not el.claims:
            raise EvidenceError(f"element {oids.name_of(el.type)} has no claims")
        seen: set[str] = set()
        for c in el.claims:
            spec = CLAIM_TYPES.get(c.type)
            if spec and not spec[1] and c.type in seen:
                raise EvidenceError(f"claim {c.name} repeated in element {oids.name_of(el.type)}")
            seen.add(c.type)
    identifiers: set[str] = set()
    for el in ev.key_elements:
        ids = el.values(K["identifier"])
        if not ids and require_key_identifier:
            raise EvidenceError("key element without an identifier claim")
        if identifiers.intersection(ids):
            raise EvidenceError(f"multiple key elements refer to the same key ({sorted(identifiers & set(ids))})")
        identifiers.update(ids)
        if el.value(K["device-bound"]) is True:
            for name, expected in (("local", True), ("extractable", False), ("never-extractable", True)):
                v = el.value(K[name])
                if v is not None and v != expected:
                    raise EvidenceError(f"device-bound=true contradicts {name}={v}")


def _resolve_signer_certificate(sig: SignatureInfo, pool: list[x509.Certificate]) -> x509.Certificate | None:
    if sig.certificate is not None:
        if sig.spki is not None and sig.spki != keys.spki_der(sig.certificate.public_key()):
            raise EvidenceError("SignerIdentifier certificate and subjectPublicKeyInfo disagree")
        return sig.certificate
    for c in pool:
        c_spki = keys.spki_der(c.public_key())
        if sig.spki is not None and c_spki == sig.spki:
            return c
        if sig.key_id is not None and (ski_of(c) == sig.key_id or keys.key_identifier(c_spki) == sig.key_id):
            return c
    return None


def verify_evidence(
    der: bytes,
    trust_anchors: list[x509.Certificate],
    extra_certificates: list[x509.Certificate] = (),
    at: dt.datetime | None = None,
    accepted_algorithms: frozenset[str] = keys.SUPPORTED_SIGNATURE_ALGORITHMS,
    require_ak_spki: bool = True,
    require_key_identifier: bool = True,
) -> VerifiedEvidence:
    """Verify Evidence per draft §6.4. Raises EvidenceError on failure."""
    at = at or dt.datetime.now(dt.UTC)
    ev = parse_evidence(der)
    check_structure(ev, require_key_identifier)
    pool = list(ev.intermediates) + list(extra_certificates)
    verified: list[VerifiedSigner] = []
    rejected: list[tuple[int, str]] = []
    for i, sig in enumerate(ev.signatures):
        try:
            if sig.algorithm not in accepted_algorithms:
                raise EvidenceError(f"signature algorithm {oids.name_of(sig.algorithm)} not acceptable")
            cert = _resolve_signer_certificate(sig, pool)
            if cert is None:
                raise EvidenceError("no certificate available for the signer (keyId / SPKI not resolvable)")
            if not keys.verify(cert.public_key(), sig.algorithm, sig.signature, ev.tbs_der):
                raise EvidenceError("signature does not verify")
            check_attestation_key_certificate(cert)
            path = validate_path(cert, pool, trust_anchors, at)
            verified.append(VerifiedSigner(i, sig.algorithm, cert, keys.spki_der(cert.public_key()), path))
        except (EvidenceError, FormatError) as e:
            rejected.append((i, str(e)))
    if not verified:
        reasons = "; ".join(f"block {i}: {r}" for i, r in rejected)
        raise EvidenceError(f"no SignatureBlock could be verified ({reasons})")
    subjects = {v.certificate.subject for v in verified}
    if len(subjects) > 1:
        raise EvidenceError("signing certificates do not share the same subject DN")
    ak_spkis = ev.transaction.values(CLAIM_AK_SPKI) if ev.transaction else []
    if require_ak_spki and not ak_spkis:
        raise EvidenceError("transaction element has no ak-spki claim")
    if ak_spkis:
        for v in verified:
            if v.spki not in ak_spkis:
                raise EvidenceError(f"verified signer (block {v.index}) is not listed in transaction ak-spki")
    return VerifiedEvidence(ev, verified, rejected)


# --------------------------------------------------------------------------
# Pretty print (format follows the draft's Appendix A)
# --------------------------------------------------------------------------


def _fmt_value(claim_type: str, value) -> str:
    kind = CLAIM_TYPES.get(claim_type, ("DER",))[0]
    if isinstance(value, bytes):
        shown = value.hex()
        if kind == SPKI:
            shown = f"{oids.name_of(keys.spki_algorithm(value))} {value.hex()[:48]}..."
        elif len(shown) > 64:
            shown = shown[:64] + "..."
    elif isinstance(value, dt.datetime):
        shown = value.strftime("%Y%m%d%H%M%SZ")
    elif isinstance(value, list):
        shown = ", ".join(oids.name_of(o) for o in value)
    else:
        shown = str(value)
    return f"[{kind}] {shown}"


def format_evidence(ev: ParsedEvidence, indent: str = "") -> str:
    out = [f"{indent}Evidence:", f"{indent}  TbsEvidence:", f"{indent}    version: {ev.version}"]
    for i, el in enumerate(ev.elements):
        out.append(f"{indent}    ReportedElement[{i}]: {oids.name_of(el.type)}")
        for j, c in enumerate(el.claims):
            out.append(f"{indent}      Claim[{j}]: {c.name}")
            out.append(f"{indent}              -> {_fmt_value(c.type, c.value)}")
    out.append(f"{indent}  Signatures ({len(ev.signatures)}):")
    for i, s in enumerate(ev.signatures):
        out.append(f"{indent}    SignatureBlock[{i}]:")
        out.append(f"{indent}      algorithm      : {oids.name_of(s.algorithm)}")
        out.append(f"{indent}      signatureValue : {s.signature.hex()[:24]}... ({len(s.signature)} bytes)")
        if s.key_id is not None:
            out.append(f"{indent}      keyId          : {s.key_id.hex()}")
        if s.spki is not None:
            out.append(f"{indent}      SPKI           : {_fmt_value(CLAIM_AK_SPKI, s.spki)}")
        if s.certificate is not None:
            out.append(f"{indent}      AK Certificate : {s.certificate.subject.rfc4514_string()}")
    out.append(f"{indent}  Intermediate Certificates: ({len(ev.intermediates)})")
    for c in ev.intermediates:
        out.append(f"{indent}    {c.subject.rfc4514_string()}")
    return "\n".join(out)
