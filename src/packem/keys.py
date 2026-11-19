"""Key, signature and PEM helpers.

Everything is algorithm-agnostic at the call sites; per-algorithm knowledge
lives in the small registries below so new algorithms (e.g. composite) can be
added in one place.
"""

import base64
import hashlib
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, mldsa, mlkem, rsa

from packem import oids
from packem.asn1 import SubjectPublicKeyInfo
from packem.errors import FormatError

# --------------------------------------------------------------------------
# PEM / DER
# --------------------------------------------------------------------------

_PEM_RE = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----\s*(.*?)\s*-----END \1-----", re.S)


def pem_blocks(data: bytes) -> list[tuple[str, bytes]]:
    """Return all (label, der) PEM blocks found in data."""
    return [
        (m.group(1).decode(), base64.b64decode(b"".join(m.group(2).split())))
        for m in _PEM_RE.finditer(data)
    ]


def read_der(data: bytes, label: str | None = None) -> bytes:
    """Accept DER or PEM. With a label, pick the first PEM block with that label."""
    if b"-----BEGIN" not in data:
        return data
    blocks = pem_blocks(data)
    for lbl, der in blocks:
        if label is None or lbl == label:
            return der
    raise FormatError(f"no PEM block labelled {label!r} found")


def to_pem(der: bytes, label: str) -> bytes:
    b64 = base64.b64encode(der).decode()
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return (f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n").encode()


# --------------------------------------------------------------------------
# Keys
# --------------------------------------------------------------------------


def load_private_key(data: bytes):
    der = read_der(data)
    try:
        return serialization.load_der_private_key(der, password=None)
    except (ValueError, TypeError) as e:
        raise FormatError(f"cannot load private key: {e}") from e


def load_public_key(data: bytes):
    der = read_der(data)
    try:
        return serialization.load_der_public_key(der)
    except (ValueError, TypeError) as e:
        raise FormatError(f"cannot load public key: {e}") from e


def spki_der(public_key) -> bytes:
    return public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def pkcs8_der(private_key) -> bytes:
    return private_key.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def spki_from_pkcs8(pkcs8: bytes) -> bytes:
    """Derive the SPKI DER of the public key matching a PKCS #8 / OneAsymmetricKey."""
    try:
        key = serialization.load_der_private_key(pkcs8, password=None)
    except (ValueError, TypeError) as e:
        raise FormatError(f"cannot parse OneAsymmetricKey: {e}") from e
    return spki_der(key.public_key())


def spki_algorithm(spki: bytes) -> str:
    return SubjectPublicKeyInfo.load(spki)["algorithm"]["algorithm"].dotted


def key_identifier(spki: bytes) -> bytes:
    """RFC 5280 §4.2.1.2 method 1: SHA-1 of the subjectPublicKey BIT STRING value."""
    bits = SubjectPublicKeyInfo.load(spki)["subject_public_key"]
    return hashlib.sha1(bits.contents[1:]).digest()  # strip unused-bits octet


# --------------------------------------------------------------------------
# Signatures
# --------------------------------------------------------------------------

_MLDSA = {
    mldsa.MLDSA44PrivateKey: oids.ID_ML_DSA_44,
    mldsa.MLDSA65PrivateKey: oids.ID_ML_DSA_65,
    mldsa.MLDSA87PrivateKey: oids.ID_ML_DSA_87,
}
_MLDSA_PUB = {
    oids.ID_ML_DSA_44: mldsa.MLDSA44PublicKey,
    oids.ID_ML_DSA_65: mldsa.MLDSA65PublicKey,
    oids.ID_ML_DSA_87: mldsa.MLDSA87PublicKey,
}
_ECDSA = {
    oids.ID_ECDSA_WITH_SHA256: hashes.SHA256,
    oids.ID_ECDSA_WITH_SHA384: hashes.SHA384,
    oids.ID_ECDSA_WITH_SHA512: hashes.SHA512,
}
_EC_DEFAULT_HASH = {256: oids.ID_ECDSA_WITH_SHA256, 384: oids.ID_ECDSA_WITH_SHA384, 521: oids.ID_ECDSA_WITH_SHA512}

#: Signature algorithms PACKeM can verify on Evidence.
SUPPORTED_SIGNATURE_ALGORITHMS = frozenset(set(_MLDSA_PUB) | set(_ECDSA) | {oids.ID_ED25519})


def sign(private_key, data: bytes) -> tuple[str, bytes]:
    """Sign data; return (signature algorithm OID, signature). Parameters are always absent."""
    for cls, oid in _MLDSA.items():
        if isinstance(private_key, cls):
            return oid, private_key.sign(data)  # pure ML-DSA, empty context
    if isinstance(private_key, ec.EllipticCurvePrivateKey):
        oid = _EC_DEFAULT_HASH[private_key.curve.key_size]
        return oid, private_key.sign(data, ec.ECDSA(_ECDSA[oid]()))
    if isinstance(private_key, ed25519.Ed25519PrivateKey):
        return oids.ID_ED25519, private_key.sign(data)
    raise FormatError(f"unsupported signing key type {type(private_key).__name__}")


def verify(public_key, algorithm: str, signature: bytes, data: bytes) -> bool:
    """Return True iff signature is valid. Raises FormatError on key/algorithm mismatch."""
    try:
        if algorithm in _MLDSA_PUB:
            if not isinstance(public_key, _MLDSA_PUB[algorithm]):
                raise FormatError("public key does not match ML-DSA parameter set")
            public_key.verify(signature, data)
        elif algorithm in _ECDSA:
            if not isinstance(public_key, ec.EllipticCurvePublicKey):
                raise FormatError("ECDSA signature with non-EC key")
            public_key.verify(signature, data, ec.ECDSA(_ECDSA[algorithm]()))
        elif algorithm == oids.ID_ED25519:
            if not isinstance(public_key, ed25519.Ed25519PublicKey):
                raise FormatError("Ed25519 signature with non-Ed25519 key")
            public_key.verify(signature, data)
        else:
            raise FormatError(f"unsupported signature algorithm {oids.name_of(algorithm)}")
    except InvalidSignature:
        return False
    return True


# --------------------------------------------------------------------------
# Security strength (bits, NIST SP 800-57 Part 1; ML-KEM/ML-DSA by NIST category)
# --------------------------------------------------------------------------

_EC_STRENGTH = {"secp256r1": 128, "secp384r1": 192, "secp521r1": 256}


def _rsa_strength(bits: int) -> int:
    for limit, strength in ((15360, 256), (7680, 192), (3072, 128), (2048, 112)):
        if bits >= limit:
            return strength
    return 80


def security_strength(spki: bytes) -> int | None:
    """Security strength in bits of the key in a SubjectPublicKeyInfo, or None if unknown."""
    try:
        pub = serialization.load_der_public_key(spki)
    except (ValueError, TypeError):
        return None
    table = [
        (mldsa.MLDSA44PublicKey, 128), (mldsa.MLDSA65PublicKey, 192), (mldsa.MLDSA87PublicKey, 256),
        (mlkem.MLKEM768PublicKey, 192), (mlkem.MLKEM1024PublicKey, 256),
        (ed25519.Ed25519PublicKey, 128), (ed448.Ed448PublicKey, 224),
    ]
    for cls, strength in table:
        if isinstance(pub, cls):
            return strength
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return _EC_STRENGTH.get(pub.curve.name)
    if isinstance(pub, rsa.RSAPublicKey):
        return _rsa_strength(pub.key_size)
    return None
