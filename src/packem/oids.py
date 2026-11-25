"""Object identifiers used by PACKeM.

Every OID that is not yet officially assigned is defined in this module, so the
values can be swapped in one place once real assignments exist.

Three groups:

1. Standard OIDs (assigned, stable): CMS, RFC 9939.
2. Key-attestation draft OIDs (draft-ietf-rats-pkix-key-attestation). The draft
   leaves them TBD; we use the placeholder values found in the draft's own
   Appendix A examples so the draft's test vectors parse unchanged.
3. PACKeM OIDs: new OIDs created for this effort. For the proof of concept they
   are allocated from a FICTITIOUS arc rooted at IANA Private Enterprise Number
   32473, which RFC 5612 reserves for use in documentation and examples. They
   MUST NOT be used in production.
"""

# --------------------------------------------------------------------------
# 1. Standard OIDs
# --------------------------------------------------------------------------

# RFC 5652 (CMS) content types
ID_DATA = "1.2.840.113549.1.7.1"
ID_SIGNED_DATA = "1.2.840.113549.1.7.2"
ID_ENVELOPED_DATA = "1.2.840.113549.1.7.3"
ID_CT_AUTH_ENVELOPED_DATA = "1.2.840.113549.1.9.16.1.23"  # RFC 5083

# RFC 9939: PKCS #8 private-key information content types
ID_CT_PRIVATE_KEY_INFO = "1.2.840.113549.1.9.16.1.52"
ID_CT_ENCR_PRIVATE_KEY_INFO = "1.2.840.113549.1.9.16.1.53"

# RFC 5652 §11.1 content-type attribute
ID_CONTENT_TYPE = "1.2.840.113549.1.9.3"

# RFC 9629: KEMRecipientInfo carried in OtherRecipientInfo
ID_ORI = "1.2.840.113549.1.9.16.13"
ID_ORI_KEM = f"{ID_ORI}.3"

# RFC 8619: HKDF as the KEMRecipientInfo KDF (RFC 9936 MUST support SHA-256)
ID_ALG_HKDF_WITH_SHA256 = "1.2.840.113549.1.9.16.3.28"
ID_ALG_HKDF_WITH_SHA384 = "1.2.840.113549.1.9.16.3.29"
ID_ALG_HKDF_WITH_SHA512 = "1.2.840.113549.1.9.16.3.30"

# NIST AES arc: key wrap (RFC 3565) and GCM (RFC 5084)
ID_AES128_WRAP = "2.16.840.1.101.3.4.1.5"
ID_AES192_WRAP = "2.16.840.1.101.3.4.1.25"
ID_AES256_WRAP = "2.16.840.1.101.3.4.1.45"
ID_AES128_GCM = "2.16.840.1.101.3.4.1.6"
ID_AES192_GCM = "2.16.840.1.101.3.4.1.26"
ID_AES256_GCM = "2.16.840.1.101.3.4.1.46"

# Signature algorithms accepted on Evidence (ECDSA is what the draft examples use)
ID_ECDSA_WITH_SHA256 = "1.2.840.10045.4.3.2"
ID_ECDSA_WITH_SHA384 = "1.2.840.10045.4.3.3"
ID_ECDSA_WITH_SHA512 = "1.2.840.10045.4.3.4"
ID_ED25519 = "1.3.101.112"

# RFC 9935 / RFC 9936: ML-KEM
ID_ALG_ML_KEM_512 = "2.16.840.1.101.3.4.4.1"
ID_ALG_ML_KEM_768 = "2.16.840.1.101.3.4.4.2"
ID_ALG_ML_KEM_1024 = "2.16.840.1.101.3.4.4.3"

# RFC 9881: ML-DSA
ID_ML_DSA_44 = "2.16.840.1.101.3.4.3.17"
ID_ML_DSA_65 = "2.16.840.1.101.3.4.3.18"
ID_ML_DSA_87 = "2.16.840.1.101.3.4.3.19"

# --------------------------------------------------------------------------
# 2. draft-ietf-rats-pkix-key-attestation (placeholders: TBDMOD2 / TBDMOD3 = 999)
# --------------------------------------------------------------------------

ID_KP_ATTESTATION_KEY = "1.3.6.1.5.5.7.3.999"  # TBDMOD2

ID_EVIDENCE = "1.3.6.1.5.5.999"  # TBDMOD3

ID_EVIDENCE_ELEMENT = f"{ID_EVIDENCE}.0"
ID_EVIDENCE_ELEMENT_TRANSACTION = f"{ID_EVIDENCE_ELEMENT}.0"
ID_EVIDENCE_ELEMENT_PLATFORM = f"{ID_EVIDENCE_ELEMENT}.1"
ID_EVIDENCE_ELEMENT_KEY = f"{ID_EVIDENCE_ELEMENT}.2"

ID_EVIDENCE_CLAIM = f"{ID_EVIDENCE}.1"

ID_EVIDENCE_CLAIM_TRANSACTION = f"{ID_EVIDENCE_CLAIM}.0"
ID_EVIDENCE_CLAIM_TRANSACTION_NONCE = f"{ID_EVIDENCE_CLAIM_TRANSACTION}.0"
ID_EVIDENCE_CLAIM_TRANSACTION_TIMESTAMP = f"{ID_EVIDENCE_CLAIM_TRANSACTION}.1"
ID_EVIDENCE_CLAIM_TRANSACTION_AK_SPKI = f"{ID_EVIDENCE_CLAIM_TRANSACTION}.2"

ID_EVIDENCE_CLAIM_PLATFORM = f"{ID_EVIDENCE_CLAIM}.1"
_PLATFORM_CLAIMS = [
    "vendor", "oemid", "hwmodel", "hwversion", "hwserial", "swname",
    "swversion", "dbgstat", "uptime", "bootcount", "fipsboot", "fipsver",
    "fipslevel", "fipsmodule", "ccmoduleid", "ccboot", "ccscheme",
    "ccrequirement", "cceallevel",
]
ID_EVIDENCE_CLAIM_PLATFORM_BY_NAME = {
    name: f"{ID_EVIDENCE_CLAIM_PLATFORM}.{i}" for i, name in enumerate(_PLATFORM_CLAIMS)
}

ID_EVIDENCE_CLAIM_KEY = f"{ID_EVIDENCE_CLAIM}.2"
ID_EVIDENCE_CLAIM_KEY_BY_NAME = {
    "identifier": f"{ID_EVIDENCE_CLAIM_KEY}.0",
    "spki": f"{ID_EVIDENCE_CLAIM_KEY}.1",
    "extractable": f"{ID_EVIDENCE_CLAIM_KEY}.2",
    "sensitive": f"{ID_EVIDENCE_CLAIM_KEY}.3",
    "never-extractable": f"{ID_EVIDENCE_CLAIM_KEY}.4",
    "local": f"{ID_EVIDENCE_CLAIM_KEY}.5",
    "expiry": f"{ID_EVIDENCE_CLAIM_KEY}.6",
    "purpose": f"{ID_EVIDENCE_CLAIM_KEY}.7",
    "device-bound": f"{ID_EVIDENCE_CLAIM_KEY}.8",
}

ID_EVIDENCE_KEY_CAPABILITY = f"{ID_EVIDENCE}.2"
_KEY_CAPABILITIES = [
    "encrypt", "decrypt", "wrap", "unwrap", "sign", "sign-recover", "verify",
    "verify-recover", "derive", "decapsulate", "encapsulate",
]
ID_EVIDENCE_KEY_CAPABILITY_BY_NAME = {
    name: f"{ID_EVIDENCE_KEY_CAPABILITY}.{i}" for i, name in enumerate(_KEY_CAPABILITIES)
}

# --------------------------------------------------------------------------
# 3. PACKeM OIDs — FICTITIOUS arc (proof of concept only)
# --------------------------------------------------------------------------

# 1.3.6.1.4.1.32473 = IANA PEN reserved for documentation (RFC 5612).
# 1.3.6.1.4.1.64279 = IANA PEN reserved for PKI Consortium
# 1.3.6.1.4.1.64279.2.1 = CM Working Group root issued by PKI Consortium 
PKIC_CMWG_ROOT = "1.3.6.1.4.1.64279.2.1"

ID_PACKEM = f"{PKIC_CMWG_ROOT}.1"

# Sub-arcs. Allocate new values here and record them in docs/PLAN.md.
ID_PACKEM_MOD = f"{ID_PACKEM}.0"    # ASN.1 module identifiers
ID_PACKEM_CT = f"{ID_PACKEM}.1"     # CMS content types
ID_PACKEM_AA = f"{ID_PACKEM}.2"     # CMS / PKCS attributes
ID_PACKEM_CLAIM = f"{ID_PACKEM}.3"  # Evidence claim types specific to key migration
ID_PACKEM_ALG = f"{ID_PACKEM}.4"    # algorithm identifiers (if any are needed)

# ASN.1 module
ID_MOD_PACKEM_2026 = f"{ID_PACKEM_MOD}.1"

# Attribute carrying the key-attestation Evidence in a PACKeM artifact.
ID_AA_PACKEM_EVIDENCE = f"{ID_PACKEM_AA}.1"


def _collect() -> dict[str, str]:
    names: dict[str, str] = {}
    for key, value in globals().items():
        if key.startswith("ID_") and isinstance(value, str):
            names[value] = key.lower().replace("_", "-")
        elif key.startswith("ID_") and key.endswith("_BY_NAME"):
            prefix = key[: -len("_BY_NAME")].lower().replace("_", "-")
            for sub, oid in value.items():
                names[oid] = f"{prefix}-{sub}"
    return names


ID_EC_PUBLIC_KEY = "1.2.840.10045.2.1"

#: Names as spelled in the defining RFCs / drafts (override the generated ones).
_SPEC_NAMES = {
    ID_DATA: "id-data",
    ID_SIGNED_DATA: "id-signedData",
    ID_ENVELOPED_DATA: "id-envelopedData",
    ID_CT_AUTH_ENVELOPED_DATA: "id-ct-authEnvelopedData",
    ID_CT_PRIVATE_KEY_INFO: "id-ct-privateKeyInfo",
    ID_CT_ENCR_PRIVATE_KEY_INFO: "id-ct-encrPrivateKeyInfo",
    ID_CONTENT_TYPE: "id-contentType",
    ID_ORI: "id-ori",
    ID_ORI_KEM: "id-ori-kem",
    ID_AES128_GCM: "id-aes128-GCM",
    ID_AES192_GCM: "id-aes192-GCM",
    ID_AES256_GCM: "id-aes256-GCM",
    ID_ECDSA_WITH_SHA256: "ecdsa-with-SHA256",
    ID_ECDSA_WITH_SHA384: "ecdsa-with-SHA384",
    ID_ECDSA_WITH_SHA512: "ecdsa-with-SHA512",
    ID_ED25519: "id-Ed25519",
    ID_EC_PUBLIC_KEY: "id-ecPublicKey",
    ID_KP_ATTESTATION_KEY: "id-kp-attestationKey",
}

#: Map of dotted OID -> human-readable name, used by dump/pretty-print code.
OID_NAMES: dict[str, str] = {**_collect(), **_SPEC_NAMES}


def name_of(oid: str) -> str:
    """Return a readable name for an OID, or the dotted string if unknown."""
    return OID_NAMES.get(oid, oid)
