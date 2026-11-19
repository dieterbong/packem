"""External test vectors: draft-ietf-rats-pkix-key-attestation Appendix A and RFC 9936 Appendix C."""

import datetime as dt
import shutil
import subprocess

import pytest

from conftest import VECTORS, vector
from packem import artifact, evidence, keys, oids, pki
from packem.errors import EvidenceError

AT = dt.datetime(2026, 11, 6, tzinfo=dt.UTC)  # draft certificates: 2026-10-30 .. 2036


def _root():
    return pki.load_certificates(vector("draft-cert-RootCA.pem"))


def _ak():
    return pki.load_certificates(vector("draft-cert-test-ak.pem"))


def test_draft_a1_parses():
    ev = evidence.parse_evidence(keys.read_der(vector("draft-a1-evidence.pem")))
    assert ev.version == 1
    assert ev.transaction.value(evidence.CLAIM_NONCE) == bytes.fromhex("deadbeefcafebabe")
    assert ev.platform.value(oids.ID_EVIDENCE_CLAIM_PLATFORM_BY_NAME["vendor"]) == "Acme Corp"
    assert ev.platform.value(oids.ID_EVIDENCE_CLAIM_PLATFORM_BY_NAME["fipslevel"]) == 3
    assert ev.signatures[0].key_id.hex() == "e8ec8f23b61e50cb5c21241cd5e816e1e9176e0e"


def test_draft_a1_verifies_with_out_of_band_ak_certificate():
    der = keys.read_der(vector("draft-a1-evidence.pem"))
    r = evidence.verify_evidence(der, _root(), extra_certificates=_ak(), at=AT)
    assert [len(s.path) for s in r.signers] == [3]


def test_draft_a1_keyid_unresolvable_without_ak_certificate():
    der = keys.read_der(vector("draft-a1-evidence.pem"))
    with pytest.raises(EvidenceError, match="no certificate available"):
        evidence.verify_evidence(der, _root(), at=AT)


def test_draft_a2_verifies_with_embedded_certificates():
    der = keys.read_der(vector("draft-a2-evidence.pem"))
    r = evidence.verify_evidence(der, _root(), at=AT)
    assert r.signers[0].certificate.subject.rfc4514_string().startswith("CN=test-ak")
    keys_ = r.evidence.key_elements
    assert len(keys_) == 2
    assert keys_[0].value(oids.ID_EVIDENCE_CLAIM_KEY_BY_NAME["purpose"]) == [
        oids.ID_EVIDENCE_KEY_CAPABILITY_BY_NAME["sign"]]


def test_draft_a2_rejected_with_wrong_trust_anchor(material):
    der = keys.read_der(vector("draft-a2-evidence.pem"))
    with pytest.raises(EvidenceError, match="no path"):
        evidence.verify_evidence(der, [material.vendor_root.cert], at=AT)


def test_draft_a2_tampered_signature_rejected():
    der = bytearray(keys.read_der(vector("draft-a2-evidence.pem")))
    # flip a byte inside the TbsEvidence (the nonce value beefcafebabedead)
    i = der.find(bytes.fromhex("beefcafebabedead"))
    der[i] ^= 0x01
    with pytest.raises(EvidenceError, match="does not verify"):
        evidence.verify_evidence(bytes(der), _root(), at=AT)


def _openssl_mlkem512_decap():
    if shutil.which("openssl") is None:
        return None
    probe = subprocess.run(["openssl", "list", "-kem-algorithms"], capture_output=True, text=True)
    return "ML-KEM-512" in probe.stdout


@pytest.mark.skipif(not _openssl_mlkem512_decap(), reason="needs OpenSSL with ML-KEM-512 (cryptography lacks it)")
def test_rfc9936_auth_enveloped_example(tmp_path):
    """Our KEMRI/HKDF/key-unwrap/AES-GCM path decrypts the RFC 9936 Appendix C example."""
    view = artifact.inspect_artifact(keys.read_der(vector("rfc9936-c-authenveloped.pem")))
    assert view.content_type == oids.ID_DATA
    r = view.recipients[0]
    assert (r.kem, r.kdf, r.wrap, r.kek_length) == (
        oids.ID_ALG_ML_KEM_512, oids.ID_ALG_HKDF_WITH_SHA256, oids.ID_AES128_WRAP, 16)

    def decap(kem_oid: str, kemct: bytes) -> bytes:
        (tmp_path / "ct").write_bytes(kemct)
        subprocess.run(["openssl", "pkeyutl", "-decap", "-inkey", str(VECTORS / "rfc9936-c-mlkem512-priv.pem"),
                        "-in", str(tmp_path / "ct"), "-secret", str(tmp_path / "ss")], check=True, capture_output=True)
        return (tmp_path / "ss").read_bytes()

    assert artifact.open_artifact(view, decapsulate=decap) == b"Hello, world!"
