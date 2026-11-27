"""PACKeM artifact: AuthEnvelopedData (RFC 5083) carrying id-ct-privateKeyInfo (RFC 9939).

Layout (docs/PLAN.md §4.1):

    ContentInfo { id-ct-authEnvelopedData,
      AuthEnvelopedData {
        version 0,
        recipientInfos { ori: KEMRecipientInfo (RFC 9629) },
        authEncryptedContentInfo { id-ct-privateKeyInfo, aes256-GCM, AEAD(OneAsymmetricKey) },
        authAttrs { content-type, id-aa-packem-evidence: Evidence },   -- AAD, visible
        mac } }
"""

import os
from dataclasses import dataclass
from typing import Callable

from asn1crypto import cms, core
from asn1crypto import x509 as ax
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from packem import keys, kem, oids
from packem.asn1 import (
    Attribute,
    Attributes,
    AuthEnvelopedContentInfo,
    AuthEnvelopedData,
    GCMParameters,
    KEMRecipientInfo,
    inner_der,
    present,
)
from packem.errors import DecryptionError, FormatError
from packem.pki import ski_of

PEM_LABEL = "CMS"  # RFC 7468 §9
GCM_NONCE_LENGTH = 12
GCM_ICV_LENGTH = 16


# --------------------------------------------------------------------------
# Recipient identification
# --------------------------------------------------------------------------


@dataclass
class Recipient:
    """Target CM's KEM public key and how to identify it in the RecipientInfo."""

    public_key: object
    rid: cms.RecipientIdentifier

    @classmethod
    def from_certificate(cls, cert: x509.Certificate) -> "Recipient":
        ski = ski_of(cert)
        if ski is not None:
            rid = cms.RecipientIdentifier({"subject_key_identifier": ski})
        else:
            c = ax.Certificate.load(cert.public_bytes(Encoding.DER))
            rid = cms.RecipientIdentifier({"issuer_and_serial_number": {
                "issuer": c.issuer, "serial_number": c.serial_number}})
        return cls(cert.public_key(), rid)

    @classmethod
    def from_public_key(cls, public_key) -> "Recipient":
        ski = keys.key_identifier(keys.spki_der(public_key))
        return cls(public_key, cms.RecipientIdentifier({"subject_key_identifier": ski}))


# --------------------------------------------------------------------------
# Attributes / AAD
# --------------------------------------------------------------------------


def _attribute(attr_type: str, value_der: bytes) -> Attribute:
    return Attribute({"attr_type": attr_type, "attr_values": [core.Any.load(value_der)]})


def _auth_attrs(content_type: str, evidence_der: bytes) -> Attributes:
    return Attributes([
        _attribute(oids.ID_CONTENT_TYPE, core.ObjectIdentifier(content_type).dump()),
        _attribute(oids.ID_AA_PACKEM_EVIDENCE, evidence_der),
    ])


def _aad(auth_attrs: Attributes | None) -> bytes:
    """RFC 5083 §2.2: DER of authAttrs with the SET OF tag instead of [1]."""
    if auth_attrs is None or not present(auth_attrs):
        return b""
    return inner_der(auth_attrs)


# --------------------------------------------------------------------------
# Generate
# --------------------------------------------------------------------------


def build_artifact(
    one_asymmetric_key: bytes,
    evidence_der: bytes,
    recipient: Recipient,
    content_encryption: str = oids.ID_AES256_GCM,
    kdf: str | None = None,
    wrap: str | None = None,
    ukm: bytes | None = None,
) -> bytes:
    """Encrypt a OneAsymmetricKey for the recipient, binding the Evidence as an authAttr. Returns DER.

    kdf and wrap default to those of the supported algorithm profile using the recipient's
    KEM, or else to the RFC 9936 defaults of that KEM. ukm (RFC 9629 user keying material)
    SHOULD be absent in PACKeM; it exists here only to test verifiers.
    """
    keys.spki_from_pkcs8(one_asymmetric_key)  # must be a parseable private key
    cek_len = kem.GCM_KEY_LENGTH.get(content_encryption)
    if cek_len is None:
        raise FormatError(f"unsupported content-encryption algorithm {oids.name_of(content_encryption)}")

    # KEMRecipientInfo (RFC 9629 §3, RFC 9936 profile)
    k = kem.kem_for_public_key(recipient.public_key)
    ap = profile_for_kem(k.oid)
    kdf = kdf or (ap.kdf if ap else k.default_kdf)
    wrap = wrap or (ap.wrap if ap else k.default_wrap)
    kek_len = kem.WRAP_KEY_LENGTH[wrap]
    ss, kemct = k.encapsulate(recipient.public_key)
    kek = kem.kdf(kdf, ss, kek_len, kem.kem_other_info(wrap, kek_len, ukm))
    cek = os.urandom(cek_len)
    fields = {
        "version": 0,
        "rid": recipient.rid,
        "kem": {"algorithm": k.oid},
        "kemct": kemct,
        "kdf": {"algorithm": kdf},
        "kek_length": kek_len,
        "wrap": {"algorithm": wrap},
        "encrypted_key": kem.wrap(wrap, kek, cek),
    }
    if ukm is not None:
        fields["ukm"] = ukm
    kemri = KEMRecipientInfo(fields)
    ri = cms.RecipientInfo(name="ori", value=cms.OtherRecipientInfo({
        "ori_type": oids.ID_ORI_KEM, "ori_value": core.Any.load(kemri.dump())}))

    # Content encryption with the Evidence as AAD
    auth_attrs = _auth_attrs(oids.ID_CT_PRIVATE_KEY_INFO, evidence_der)
    nonce = os.urandom(GCM_NONCE_LENGTH)
    ciphertext, tag = kem.gcm_encrypt(cek, nonce, one_asymmetric_key, _aad(auth_attrs))

    aed = AuthEnvelopedData({
        "version": 0,
        "recipient_infos": [ri],
        "auth_encrypted_content_info": {
            "content_type": oids.ID_CT_PRIVATE_KEY_INFO,
            "content_encryption_algorithm": {
                "algorithm": content_encryption,
                "parameters": core.Any.load(GCMParameters({"aes_nonce": nonce, "aes_icv_len": GCM_ICV_LENGTH}).dump()),
            },
            "encrypted_content": ciphertext,
        },
        "auth_attrs": auth_attrs,
        "mac": tag,
    })
    return AuthEnvelopedContentInfo({"content_type": oids.ID_CT_AUTH_ENVELOPED_DATA, "content": aed}).dump()


# --------------------------------------------------------------------------
# Inspect (no key needed: the Evidence is visible)
# --------------------------------------------------------------------------


@dataclass
class KemRecipientView:
    rid: str
    kem: str
    kdf: str
    kek_length: int
    wrap: str
    kemct_length: int
    raw: KEMRecipientInfo

    @property
    def ukm(self) -> bytes | None:
        """RFC 9629 user keying material, or None. The spec says it SHOULD be absent."""
        return self.raw["ukm"].native if present(self.raw["ukm"]) else None


@dataclass
class ArtifactView:
    der: bytes
    aed: AuthEnvelopedData
    content_type: str
    content_encryption: str
    gcm_nonce: bytes
    gcm_icv_length: int
    ciphertext_length: int
    recipients: list[KemRecipientView]
    other_recipients: list[str]
    attributes: dict[str, list[bytes]]  # attr type OID -> list of value DERs

    @property
    def evidence_der(self) -> bytes | None:
        v = self.attributes.get(oids.ID_AA_PACKEM_EVIDENCE)
        return v[0] if v else None


def _rid_text(rid: cms.RecipientIdentifier) -> str:
    if rid.name == "subject_key_identifier":
        return f"subjectKeyIdentifier {rid.chosen.native.hex()}"
    ias = rid.chosen
    return f"issuerAndSerialNumber {ias['issuer'].human_friendly} / {ias['serial_number'].native}"


def inspect_artifact(der: bytes) -> ArtifactView:
    """Parse the artifact without decrypting. Validates the RFC 5083 / PACKeM framing."""
    try:
        ci = AuthEnvelopedContentInfo.load(der, strict=True)
        if ci["content_type"].dotted != oids.ID_CT_AUTH_ENVELOPED_DATA:
            raise FormatError(f"ContentInfo type is {oids.name_of(ci['content_type'].dotted)}, expected authEnvelopedData")
        aed = ci["content"]
        if aed["version"].native != 0:
            raise FormatError("AuthEnvelopedData version must be 0")
        eci = aed["auth_encrypted_content_info"]
        alg = eci["content_encryption_algorithm"]
        if alg["algorithm"].dotted not in kem.GCM_KEY_LENGTH:
            raise FormatError(f"unsupported content-encryption algorithm {oids.name_of(alg['algorithm'].dotted)}")
        params = GCMParameters.load(alg["parameters"].dump())
        recips, others = [], []
        for ri in aed["recipient_infos"]:
            if ri.name == "ori" and ri.chosen["ori_type"].dotted == oids.ID_ORI_KEM:
                kr = KEMRecipientInfo.load(ri.chosen["ori_value"].dump())
                if kr["version"].native != 0:
                    raise FormatError("KEMRecipientInfo version must be 0")
                recips.append(KemRecipientView(
                    _rid_text(kr["rid"]), kr["kem"]["algorithm"].dotted, kr["kdf"]["algorithm"].dotted,
                    kr["kek_length"].native, kr["wrap"]["algorithm"].dotted, len(kr["kemct"].native), kr))
            else:
                others.append(ri.name)
        attrs: dict[str, list[bytes]] = {}
        if present(aed["auth_attrs"]):
            for a in aed["auth_attrs"]:
                attrs.setdefault(a["attr_type"].dotted, []).extend(v.dump() for v in a["attr_values"])
        ct = eci["encrypted_content"].native
        return ArtifactView(
            der, aed, eci["content_type"].dotted, alg["algorithm"].dotted, params["aes_nonce"].native,
            params["aes_icv_len"].native, len(ct) if ct is not None else 0, recips, others, attrs)
    except FormatError:
        raise
    except (ValueError, TypeError, KeyError) as e:
        raise FormatError(f"malformed artifact: {e}") from e


@dataclass(frozen=True)
class AlgorithmProfile:
    """An algorithm profile of the spec (section "Algorithm Profiles")."""

    name: str
    kem: str
    kdf: str
    kek_length: int
    wrap: str
    content_encryption: str
    nonce_length: int
    icv_length: int
    #: Evidence signature algorithm that implementations MUST support
    evidence_signature: str
    #: lowest security strength (bits) of the KEM, KDF, key wrap and content encryption
    security_strength: int

    def mismatch(self, view: "ArtifactView") -> str | None:
        """Why the message does not use this profile, or None if it does."""
        r = view.recipients[0]
        for f in ("kem", "kdf", "kek_length", "wrap"):
            actual, expected = getattr(r, f), getattr(self, f)
            if actual != expected:
                show = (lambda v: oids.name_of(v) if isinstance(v, str) else v)
                return f"KEMRecipientInfo {f} is {show(actual)}, the {self.name} requires {show(expected)}"
        if view.content_encryption != self.content_encryption:
            return (f"content encryption is {oids.name_of(view.content_encryption)}, "
                    f"the {self.name} requires {oids.name_of(self.content_encryption)}")
        if len(view.gcm_nonce) != self.nonce_length or view.gcm_icv_length != self.icv_length:
            return (f"GCMParameters must use a {self.nonce_length}-octet nonce and a "
                    f"{self.icv_length}-octet ICV in the {self.name}")
        return None


#: Spec section "Minimal PACKeM Profile".
MINIMAL_PACKEM_PROFILE = AlgorithmProfile(
    name="Minimal PACKeM Profile",
    kem=oids.ID_ALG_ML_KEM_1024,
    kdf=oids.ID_ALG_HKDF_WITH_SHA512,
    kek_length=32,
    wrap=oids.ID_AES256_WRAP,
    content_encryption=oids.ID_AES256_GCM,
    nonce_length=12,
    icv_length=16,
    evidence_signature=oids.ID_ML_DSA_87,
    security_strength=256,
)

#: Profiles this implementation supports. Add new ones here (e.g. with composite KEMs).
ALGORITHM_PROFILES: tuple[AlgorithmProfile, ...] = (MINIMAL_PACKEM_PROFILE,)


def profile_for_kem(kem_oid: str) -> AlgorithmProfile | None:
    return next((p for p in ALGORITHM_PROFILES if p.kem == kem_oid), None)


def check_security_strength(algorithm_profile: AlgorithmProfile, key_spki: bytes) -> str:
    """Spec "Algorithm Profiles": the profile MUST NOT be weaker than the Migrating Key.

    Raises FormatError when it is; returns a description of the check.
    The strength of an unknown key algorithm cannot be determined: the check is skipped.
    """
    strength = keys.security_strength(key_spki)
    alg = oids.name_of(keys.spki_algorithm(key_spki))
    if strength is None:
        return f"strength of {alg} unknown to this implementation; not checked"
    if strength > algorithm_profile.security_strength:
        raise FormatError(f"the {algorithm_profile.name} ({algorithm_profile.security_strength} bits) is weaker "
                          f"than the Migrating Key ({alg}, {strength} bits)")
    return f"{algorithm_profile.name} {algorithm_profile.security_strength} bits >= {alg} {strength} bits"


def match_algorithm_profile(view: ArtifactView) -> AlgorithmProfile:
    """The supported algorithm profile the message uses. Raises FormatError if none matches."""
    reasons = []
    for p in ALGORITHM_PROFILES:
        why = p.mismatch(view)
        if why is None:
            return p
        reasons.append(why)
    raise FormatError("the message matches no supported algorithm profile: " + "; ".join(reasons))


def check_packem_framing(view: ArtifactView) -> AlgorithmProfile:
    """PACKeM format rules on top of RFC 5083 (spec section "PACKeM Message Format").

    Returns the algorithm profile the message uses.
    """
    aed = view.aed
    if present(aed["originator_info"]):
        raise FormatError("originatorInfo must be absent")
    if view.other_recipients or len(view.recipients) != 1:
        raise FormatError("exactly one RecipientInfo, a KEMRecipientInfo, is required "
                          f"(found {len(view.recipients)} KEMRI, {len(view.other_recipients)} other)")
    r = view.recipients[0]
    if r.raw["rid"].name != "subject_key_identifier":
        raise FormatError("KEMRecipientInfo rid must be a subjectKeyIdentifier")
    algorithm_profile = match_algorithm_profile(view)
    for f in ("kem", "kdf", "wrap"):
        if present(r.raw[f]["parameters"]):
            raise FormatError(f"KEMRecipientInfo {f} parameters must be absent")
    if view.content_type != oids.ID_CT_PRIVATE_KEY_INFO:
        raise FormatError(f"inner content type is {oids.name_of(view.content_type)}, expected id-ct-privateKeyInfo")
    if set(view.attributes) != {oids.ID_CONTENT_TYPE, oids.ID_AA_PACKEM_EVIDENCE}:
        extra = sorted(oids.name_of(a) for a in set(view.attributes) - {oids.ID_CONTENT_TYPE, oids.ID_AA_PACKEM_EVIDENCE})
        if extra:
            raise FormatError(f"unexpected authAttrs: {', '.join(extra)}")
    cts = view.attributes.get(oids.ID_CONTENT_TYPE, [])
    if len(cts) != 1 or core.ObjectIdentifier.load(cts[0]).dotted != view.content_type:
        raise FormatError("authAttrs must carry exactly one content-type attribute matching the content")
    evs = view.attributes.get(oids.ID_AA_PACKEM_EVIDENCE, [])
    if len(evs) != 1:
        raise FormatError(f"authAttrs must carry exactly one id-aa-packem-evidence value (found {len(evs)})")
    return algorithm_profile


# --------------------------------------------------------------------------
# Open (decrypt)
# --------------------------------------------------------------------------


#: (kem OID, KEM ciphertext) -> shared secret. Lets decapsulation happen elsewhere (e.g. inside the Target CM).
Decapsulator = Callable[[str, bytes], bytes]


def open_artifact(
    view: ArtifactView,
    recipient_private_key=None,
    decapsulate: Decapsulator | None = None,
    recipient_ski: bytes | None = None,
) -> bytes:
    """Decapsulate, unwrap the CEK and AEAD-decrypt. Returns the plaintext content (the OneAsymmetricKey).

    Give either recipient_private_key or a decapsulate callback. Works for any
    AuthEnvelopedData with KEMRecipientInfo (also used on the RFC 9936 example).
    """
    if decapsulate is None:
        if recipient_private_key is None:
            raise DecryptionError("a recipient private key or a decapsulate callback is required")

        def decapsulate(kem_oid: str, kemct: bytes) -> bytes:
            return kem.kem_for_oid(kem_oid).decapsulate(recipient_private_key, kemct)

        recipient_ski = keys.key_identifier(keys.spki_der(recipient_private_key.public_key()))
    my_ski = recipient_ski or b""
    # Try recipients addressed to us first, then the rest (rid may be issuerAndSerialNumber).
    ordered = sorted(view.recipients, key=lambda r: r.rid != f"subjectKeyIdentifier {my_ski.hex()}")
    last_error: Exception | None = None
    for r in ordered:
        kr = r.raw
        try:
            ss = decapsulate(r.kem, kr["kemct"].native)
            ukm = kr["ukm"].native
            kek = kem.kdf(r.kdf, ss, r.kek_length, kem.kem_other_info(r.wrap, r.kek_length, ukm))
            cek = kem.unwrap(r.wrap, kek, kr["encrypted_key"].native)
            break
        except DecryptionError as e:
            last_error = e
    else:
        raise DecryptionError(f"no recipient could be opened with this key: {last_error}")
    if len(cek) != kem.GCM_KEY_LENGTH[view.content_encryption]:
        raise DecryptionError("content-encryption key has the wrong length for the algorithm")
    eci = view.aed["auth_encrypted_content_info"]
    tag = view.aed["mac"].native
    if len(tag) != view.gcm_icv_length:
        raise DecryptionError("mac length differs from GCMParameters.aes-ICVlen")
    return kem.gcm_decrypt(cek, view.gcm_nonce, eci["encrypted_content"].native or b"", tag,
                           _aad(view.aed["auth_attrs"]))


# --------------------------------------------------------------------------
# Pretty print
# --------------------------------------------------------------------------


def format_artifact(view: ArtifactView) -> str:
    from packem import evidence  # local import: evidence does not depend on artifact

    out = [
        "PACKeM message:",
        f"  ContentInfo         : {oids.name_of(oids.ID_CT_AUTH_ENVELOPED_DATA)}",
        "  AuthEnvelopedData   : version 0",
        f"  RecipientInfos ({len(view.recipients) + len(view.other_recipients)}):",
    ]
    for i, r in enumerate(view.recipients):
        out += [
            f"    [{i}] KEMRecipientInfo",
            f"        rid       : {r.rid}",
            f"        kem       : {oids.name_of(r.kem)} (kemct {r.kemct_length} bytes)",
            f"        kdf       : {oids.name_of(r.kdf)}",
            f"        wrap      : {oids.name_of(r.wrap)} (kekLength {r.kek_length})",
        ]
        if r.ukm is not None:
            out.append(f"        ukm       : {len(r.ukm)} bytes (SHOULD be absent)")
    for name in view.other_recipients:
        out.append(f"    [-] {name} (not supported by PACKeM)")
    out += [
        "  AuthEncryptedContentInfo:",
        f"    contentType       : {oids.name_of(view.content_type)}",
        f"    algorithm         : {oids.name_of(view.content_encryption)} "
        f"(nonce {view.gcm_nonce.hex()}, ICV {view.gcm_icv_length})",
        f"    encryptedContent  : {view.ciphertext_length} bytes",
        f"  mac                 : {view.aed['mac'].native.hex()}",
        f"  authAttrs ({sum(len(v) for v in view.attributes.values())}):",
    ]
    for t, values in view.attributes.items():
        for v in values:
            if t == oids.ID_CONTENT_TYPE:
                out.append(f"    {oids.name_of(t)}: {oids.name_of(core.ObjectIdentifier.load(v).dotted)}")
            elif t == oids.ID_AA_PACKEM_EVIDENCE:
                out.append(f"    {oids.name_of(t)}:")
                try:
                    out.append(evidence.format_evidence(evidence.parse_evidence(v), indent="      "))
                except Exception as e:  # dump must not die on bad Evidence
                    out.append(f"      <unparseable Evidence: {e}>")
            else:
                out.append(f"    {oids.name_of(t)}: {v.hex()[:64]}")
    return "\n".join(out)
