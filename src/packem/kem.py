"""KEMRecipientInfo (RFC 9629) building blocks: KEM, KDF, key-wrap and AEAD registries.

The KEM layer is deliberately pluggable: composite KEMs
(draft-ietf-lamps-pq-composite-kem) are expected later and only need a new
``KemAlgorithm`` entry in ``KEMS`` plus a key-type mapping in ``kem_for_public_key``.
"""

from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, keywrap
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from packem import oids
from packem.asn1 import CMSORIforKEMOtherInfo
from packem.errors import DecryptionError, FormatError

# --------------------------------------------------------------------------
# KEMs
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class KemAlgorithm:
    oid: str
    public_key_type: type
    private_key_type: type
    #: RFC 9936 defaults for the KEMRecipientInfo profile
    default_kdf: str
    default_wrap: str

    def encapsulate(self, public_key) -> tuple[bytes, bytes]:
        """Return (shared_secret, ciphertext)."""
        if not isinstance(public_key, self.public_key_type):
            raise FormatError(f"public key is not {oids.name_of(self.oid)}")
        return public_key.encapsulate()

    def decapsulate(self, private_key, ciphertext: bytes) -> bytes:
        if not isinstance(private_key, self.private_key_type):
            raise DecryptionError(f"recipient key is not {oids.name_of(self.oid)}")
        try:
            return private_key.decapsulate(ciphertext)
        except ValueError as e:
            raise DecryptionError(f"KEM decapsulation failed: {e}") from e


# ML-KEM-512 is absent: cryptography 50 does not implement it. Callers can still
# open such artifacts by supplying their own decapsulation (see artifact.open_artifact).
KEMS: dict[str, KemAlgorithm] = {
    oids.ID_ALG_ML_KEM_768: KemAlgorithm(
        oids.ID_ALG_ML_KEM_768, mlkem.MLKEM768PublicKey, mlkem.MLKEM768PrivateKey,
        oids.ID_ALG_HKDF_WITH_SHA256, oids.ID_AES256_WRAP),
    oids.ID_ALG_ML_KEM_1024: KemAlgorithm(
        oids.ID_ALG_ML_KEM_1024, mlkem.MLKEM1024PublicKey, mlkem.MLKEM1024PrivateKey,
        oids.ID_ALG_HKDF_WITH_SHA256, oids.ID_AES256_WRAP),
}


def kem_for_public_key(public_key) -> KemAlgorithm:
    for k in KEMS.values():
        if isinstance(public_key, k.public_key_type):
            return k
    raise FormatError(f"no KEM registered for recipient key type {type(public_key).__name__}")


def kem_for_oid(oid: str) -> KemAlgorithm:
    try:
        return KEMS[oid]
    except KeyError:
        raise DecryptionError(f"unsupported KEM {oids.name_of(oid)}") from None


# --------------------------------------------------------------------------
# KDF (RFC 8619 HKDF; RFC 9936 §2.2.1: salt unused, IKM=ss, info=CMSORIforKEMOtherInfo)
# --------------------------------------------------------------------------

_HKDF = {
    oids.ID_ALG_HKDF_WITH_SHA256: hashes.SHA256,
    oids.ID_ALG_HKDF_WITH_SHA384: hashes.SHA384,
    oids.ID_ALG_HKDF_WITH_SHA512: hashes.SHA512,
}


def kdf(kdf_oid: str, ikm: bytes, length: int, info: bytes) -> bytes:
    try:
        h = _HKDF[kdf_oid]
    except KeyError:
        raise DecryptionError(f"unsupported KDF {oids.name_of(kdf_oid)}") from None
    # salt=None => HashLen zero octets, which HMAC treats identically to the empty salt.
    return HKDF(algorithm=h(), length=length, salt=None, info=info).derive(ikm)


def kem_other_info(wrap_oid: str, kek_length: int, ukm: bytes | None = None) -> bytes:
    v = {"wrap": {"algorithm": wrap_oid}, "kek_length": kek_length}
    if ukm is not None:
        v["ukm"] = ukm
    return CMSORIforKEMOtherInfo(v).dump()


# --------------------------------------------------------------------------
# Key wrap (RFC 3394 via RFC 3565 OIDs)
# --------------------------------------------------------------------------

WRAP_KEY_LENGTH = {oids.ID_AES128_WRAP: 16, oids.ID_AES192_WRAP: 24, oids.ID_AES256_WRAP: 32}


def wrap(wrap_oid: str, kek: bytes, key: bytes) -> bytes:
    if WRAP_KEY_LENGTH.get(wrap_oid) != len(kek):
        raise FormatError("KEK length inconsistent with key-wrap algorithm")
    return keywrap.aes_key_wrap(kek, key)


def unwrap(wrap_oid: str, kek: bytes, wrapped: bytes) -> bytes:
    if wrap_oid not in WRAP_KEY_LENGTH:
        raise DecryptionError(f"unsupported key-wrap algorithm {oids.name_of(wrap_oid)}")
    if WRAP_KEY_LENGTH[wrap_oid] != len(kek):
        raise DecryptionError("kekLength inconsistent with key-wrap algorithm")
    try:
        return keywrap.aes_key_unwrap(kek, wrapped)
    except keywrap.InvalidUnwrap as e:
        raise DecryptionError("content-encryption key unwrap failed (wrong recipient key?)") from e


# --------------------------------------------------------------------------
# Content AEAD (RFC 5084 AES-GCM)
# --------------------------------------------------------------------------

GCM_KEY_LENGTH = {oids.ID_AES128_GCM: 16, oids.ID_AES192_GCM: 24, oids.ID_AES256_GCM: 32}


def gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    """Return (ciphertext, 16-byte tag)."""
    out = AESGCM(key).encrypt(nonce, plaintext, aad)
    return out[:-16], out[-16:]


def gcm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes) -> bytes:
    """Decrypt and authenticate; supports the RFC 5084 ICV lengths 12..16."""
    if not 12 <= len(tag) <= 16:
        raise DecryptionError(f"invalid GCM ICV length {len(tag)}")
    d = Cipher(algorithms.AES(key), modes.GCM(nonce, tag, min_tag_length=len(tag))).decryptor()
    d.authenticate_additional_data(aad)
    try:
        return d.update(ciphertext) + d.finalize()
    except InvalidTag as e:
        raise DecryptionError("authentication failed: ciphertext or authAttrs were modified") from e
