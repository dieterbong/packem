"""Certificate path validation and demo PKI generation.

``cryptography``'s built-in path validator only implements Web PKI profiles,
which reject attestation-key certificates (no serverAuth / clientAuth EKU, etc.).
PACKeM therefore uses a small validator of its own: issuer/subject chaining,
signature, validity period, CA basicConstraints and keyCertSign on issuers, and
the attestation-key requirements of the draft (§3.2) on the leaf.
"""

import datetime as dt
from dataclasses import dataclass

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
from cryptography.x509.oid import NameOID

from packem import oids
from packem.errors import EvidenceError

MAX_PATH_LENGTH = 8


def load_certificates(data: bytes) -> list[x509.Certificate]:
    if b"-----BEGIN" in data:
        return x509.load_pem_x509_certificates(data)
    return [x509.load_der_x509_certificate(data)]


def ski_of(cert: x509.Certificate) -> bytes | None:
    try:
        return cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
    except x509.ExtensionNotFound:
        return None


def _check_validity(cert: x509.Certificate, at: dt.datetime, what: str) -> None:
    if not (cert.not_valid_before_utc <= at <= cert.not_valid_after_utc):
        raise EvidenceError(f"{what} certificate '{cert.subject.rfc4514_string()}' is not valid at {at.isoformat()}")


def _check_issuer_constraints(cert: x509.Certificate) -> None:
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        bc = None
    if bc is None or not bc.ca:
        raise EvidenceError(f"issuer '{cert.subject.rfc4514_string()}' is not a CA")
    try:
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        if not ku.key_cert_sign:
            raise EvidenceError(f"issuer '{cert.subject.rfc4514_string()}' lacks keyCertSign")
    except x509.ExtensionNotFound:
        pass


def _issued_by(child: x509.Certificate, issuer: x509.Certificate) -> bool:
    if child.issuer != issuer.subject:
        return False
    try:
        child.verify_directly_issued_by(issuer)
    except (InvalidSignature, ValueError, TypeError):
        return False
    return True


def check_attestation_key_certificate(cert: x509.Certificate) -> None:
    """Draft §3.2 / §6.4: KU digitalSignature and EKU containing id-kp-attestationKey."""
    try:
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        raise EvidenceError("AK certificate has no KeyUsage extension") from None
    if not ku.digital_signature:
        raise EvidenceError("AK certificate KeyUsage lacks digitalSignature")
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        raise EvidenceError("AK certificate has no ExtendedKeyUsage extension") from None
    if x509.ObjectIdentifier(oids.ID_KP_ATTESTATION_KEY) not in eku:
        raise EvidenceError("AK certificate EKU lacks id-kp-attestationKey")


def validate_path(
    leaf: x509.Certificate,
    intermediates: list[x509.Certificate],
    trust_anchors: list[x509.Certificate],
    at: dt.datetime,
) -> list[x509.Certificate]:
    """Build and validate a path leaf -> ... -> trust anchor. Returns the path (leaf first)."""
    _check_validity(leaf, at, "end-entity")
    if any(leaf == ta for ta in trust_anchors):
        return [leaf]
    path = [leaf]
    current = leaf
    for _ in range(MAX_PATH_LENGTH):
        for ta in trust_anchors:
            if _issued_by(current, ta):
                return path + [ta]
        nxt = next((c for c in intermediates if c not in path and _issued_by(current, c)), None)
        if nxt is None:
            raise EvidenceError(
                f"no path from '{leaf.subject.rfc4514_string()}' to a trust anchor "
                f"(stuck at issuer '{current.issuer.rfc4514_string()}')"
            )
        _check_validity(nxt, at, "intermediate")
        _check_issuer_constraints(nxt)
        path.append(nxt)
        current = nxt
    raise EvidenceError("certification path too long")


# --------------------------------------------------------------------------
# Demo PKI (proof of concept only)
# --------------------------------------------------------------------------


@dataclass
class Issued:
    key: object
    cert: x509.Certificate


def _name(cn: str, org: str) -> x509.Name:
    return x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
    ])


def _builder(subject, issuer_name, public_key, days, now):
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=days))
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
    )


def make_ca(cn: str, org: str, issuer: Issued | None = None, days: int = 3650, now=None, key=None) -> Issued:
    now = now or dt.datetime.now(dt.UTC)
    key = key or mldsa.MLDSA87PrivateKey.generate()
    subject = _name(cn, org)
    b = _builder(subject, issuer.cert.subject if issuer else subject, key.public_key(), days, now)
    b = b.add_extension(x509.BasicConstraints(ca=True, path_length=None if issuer is None else 0), critical=True)
    b = b.add_extension(
        x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True
    )
    if issuer:
        b = b.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.cert.public_key()), critical=False
        )
    return Issued(key, b.sign(issuer.key if issuer else key, None))


def make_attestation_key(cn: str, org: str, issuer: Issued, days: int = 3650, now=None, key=None) -> Issued:
    """ML-DSA-87 AK certificate per draft §3.2 (KU digitalSignature, critical EKU attestationKey only)."""
    now = now or dt.datetime.now(dt.UTC)
    key = key or mldsa.MLDSA87PrivateKey.generate()
    b = _builder(_name(cn, org), issuer.cert.subject, key.public_key(), days, now)
    b = b.add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    b = b.add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
    b = b.add_extension(x509.ExtendedKeyUsage([x509.ObjectIdentifier(oids.ID_KP_ATTESTATION_KEY)]), critical=True)
    b = b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.cert.public_key()), critical=False)
    return Issued(key, b.sign(issuer.key, None))


def make_kem_recipient(cn: str, org: str, issuer: Issued, days: int = 3650, now=None, key=None) -> Issued:
    """ML-KEM-1024 recipient certificate (RFC 9935: KU keyEncipherment only)."""
    now = now or dt.datetime.now(dt.UTC)
    key = key or mlkem.MLKEM1024PrivateKey.generate()
    b = _builder(_name(cn, org), issuer.cert.subject, key.public_key(), days, now)
    b = b.add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    b = b.add_extension(x509.KeyUsage(False, False, True, False, False, False, False, False, False), critical=True)
    b = b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.cert.public_key()), critical=False)
    return Issued(key, b.sign(issuer.key, None))


__all__ = [
    "Issued",
    "check_attestation_key_certificate",
    "load_certificates",
    "make_attestation_key",
    "make_ca",
    "make_kem_recipient",
    "ski_of",
    "validate_path",
]
