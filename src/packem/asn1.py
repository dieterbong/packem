"""ASN.1 schemas (asn1crypto) for Evidence, AuthEnvelopedData and KEMRecipientInfo.

Why our own schemas instead of ``asn1crypto.cms`` / ``asn1crypto.keys``:

* asn1crypto 1.5.1 predates the PQC algorithms. ``keys.PublicKeyInfo`` raises
  ``KeyError`` on ML-KEM / ML-DSA OIDs, so SPKIs are modelled generically here.
* It has no KEMRecipientInfo (RFC 9629).
* Its CMS attribute classes dispatch on known OIDs; we need opaque values.

Pitfalls (see docs/PLAN.md, environment notes):

* EXPLICIT tagging declared on ``core.Any`` is silently dropped on encode. All
  explicitly-tagged fields therefore use concrete classes.
* ``dump()`` on a tagged child includes the tag. Use ``.untag().dump()`` for the
  inner DER. For ``authAttrs [1] IMPLICIT`` this yields exactly the SET OF
  encoding RFC 5083 §2.2 requires as AAD.
"""

from asn1crypto import cms, core
from asn1crypto import x509 as ax

# --------------------------------------------------------------------------
# Generic PKIX pieces
# --------------------------------------------------------------------------


class AnyAlgorithmIdentifier(core.Sequence):
    _fields = [
        ("algorithm", core.ObjectIdentifier),
        ("parameters", core.Any, {"optional": True}),
    ]


class SubjectPublicKeyInfo(core.Sequence):
    """Algorithm-agnostic SPKI (works for ML-KEM, ML-DSA, composite, ...)."""

    _fields = [
        ("algorithm", AnyAlgorithmIdentifier),
        ("subject_public_key", core.BitString),
    ]


# --------------------------------------------------------------------------
# draft-ietf-rats-pkix-key-attestation (module uses EXPLICIT TAGS)
# --------------------------------------------------------------------------


class Certificates(core.SequenceOf):
    _child_spec = ax.Certificate  # parsed lazily; original bytes preserved


class SignerIdentifier(core.Sequence):
    _fields = [
        ("key_id", core.OctetString, {"explicit": 0, "optional": True}),
        ("subject_public_key_info", SubjectPublicKeyInfo, {"explicit": 1, "optional": True}),
        ("certificate", ax.Certificate, {"explicit": 2, "optional": True}),
    ]


class SignatureBlock(core.Sequence):
    _fields = [
        ("sid", SignerIdentifier),
        ("signature_algorithm", AnyAlgorithmIdentifier),
        ("signature_value", core.OctetString),
    ]


class SignatureBlocks(core.SequenceOf):
    _child_spec = SignatureBlock


class ReportedClaim(core.Sequence):
    _fields = [
        ("claim_type", core.ObjectIdentifier),
        ("value", core.Any),
    ]


class ReportedClaims(core.SequenceOf):
    _child_spec = ReportedClaim


class ReportedElement(core.Sequence):
    _fields = [
        ("element_type", core.ObjectIdentifier),
        ("claims", ReportedClaims),
    ]


class ReportedElements(core.SequenceOf):
    _child_spec = ReportedElement


class TbsEvidence(core.Sequence):
    _fields = [
        ("version", core.Integer),
        ("reported_elements", ReportedElements),
    ]


class Evidence(core.Sequence):
    _fields = [
        ("tbs", TbsEvidence),
        ("signatures", SignatureBlocks),
        ("intermediate_certificates", Certificates, {"explicit": 0, "optional": True}),
    ]


class KeyPurposes(core.SequenceOf):
    _child_spec = core.ObjectIdentifier


# --------------------------------------------------------------------------
# CMS: attributes, AuthEnvelopedData (RFC 5083), KEMRecipientInfo (RFC 9629)
# --------------------------------------------------------------------------


class AttributeValues(core.SetOf):
    _child_spec = core.Any


class Attribute(core.Sequence):
    _fields = [
        ("attr_type", core.ObjectIdentifier),
        ("attr_values", AttributeValues),
    ]


class Attributes(core.SetOf):
    _child_spec = Attribute


class GCMParameters(core.Sequence):
    """RFC 5084."""

    _fields = [
        ("aes_nonce", core.OctetString),
        ("aes_icv_len", core.Integer, {"default": 12}),
    ]


class EncryptedContentInfo(core.Sequence):
    _fields = [
        ("content_type", core.ObjectIdentifier),
        ("content_encryption_algorithm", AnyAlgorithmIdentifier),
        ("encrypted_content", core.OctetString, {"implicit": 0, "optional": True}),
    ]


class AuthEnvelopedData(core.Sequence):
    _fields = [
        ("version", core.Integer),
        ("originator_info", cms.OriginatorInfo, {"implicit": 0, "optional": True}),
        ("recipient_infos", cms.RecipientInfos),
        ("auth_encrypted_content_info", EncryptedContentInfo),
        ("auth_attrs", Attributes, {"implicit": 1, "optional": True}),
        ("mac", core.OctetString),
        ("unauth_attrs", Attributes, {"implicit": 2, "optional": True}),
    ]


class AuthEnvelopedContentInfo(core.Sequence):
    """ContentInfo specialised to id-ct-authEnvelopedData (the only type PACKeM emits)."""

    _fields = [
        ("content_type", core.ObjectIdentifier),
        ("content", AuthEnvelopedData, {"explicit": 0}),
    ]


class KEMRecipientInfo(core.Sequence):
    _fields = [
        ("version", core.Integer),
        ("rid", cms.RecipientIdentifier),
        ("kem", AnyAlgorithmIdentifier),
        ("kemct", core.OctetString),
        ("kdf", AnyAlgorithmIdentifier),
        ("kek_length", core.Integer),
        ("ukm", core.OctetString, {"explicit": 0, "optional": True}),
        ("wrap", AnyAlgorithmIdentifier),
        ("encrypted_key", core.OctetString),
    ]


class CMSORIforKEMOtherInfo(core.Sequence):
    _fields = [
        ("wrap", AnyAlgorithmIdentifier),
        ("kek_length", core.Integer),
        ("ukm", core.OctetString, {"explicit": 0, "optional": True}),
    ]


def inner_der(value: core.Asn1Value) -> bytes:
    """DER of a (possibly tagged) child without its context tag."""
    return value.untag().dump() if value.explicit or value.implicit else value.dump()


def present(value: core.Asn1Value) -> bool:
    """True if an OPTIONAL field is present. Never use ``.native`` for this: it parses recursively."""
    return not isinstance(value, core.Void)
