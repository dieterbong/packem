import os
from dataclasses import dataclass
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

from packem import keys, pki, profile
from packem.evidence import Signer

VECTORS = Path(__file__).parent / "vectors"

KEK_ID = "6f1d2c3b-8a47-4e0f-9b3e-2d5c7a9e1f04"


def vector(name: str) -> bytes:
    return (VECTORS / name).read_bytes()


@dataclass
class Material:
    # source side (vendor of the SourceHSM)
    vendor_root: pki.Issued
    vendor_int: pki.Issued
    ak: pki.Issued
    # target side (vendor of the TargetHSM)
    target_root: pki.Issued
    target_int: pki.Issued
    target_ak: pki.Issued
    kek: mlkem.MLKEM1024PrivateKey
    kek_evidence: bytes
    migrated_pkcs8: bytes
    platform: dict
    nonce: bytes

    @property
    def signer(self) -> Signer:
        return Signer(self.ak.key, self.ak.cert)

    @property
    def recipient_info(self):
        return profile.verify_kek_evidence(self.kek_evidence, [self.target_root.cert]).recipient


PLATFORM = {
    "hwserial": "SN-0001",
    "fipsboot": True,
    "fipsver": "FIPS 140-3",
    "fipslevel": 3,
    "fipsmodule": "Example HSM Cryptographic Module v1.0",
    "ccmoduleid": "Example HSM v1.0",
    "ccboot": True,
    "ccscheme": "CCRA:2022",
    "ccrequirement": "EN 419 221-5:2018",
    "cceallevel": "EAL4+ALC_FLR.2,AVA_VAN.5",
}


@pytest.fixture(scope="session")
def material() -> Material:
    root = pki.make_ca("Test Vendor Root", "Test Vendor")
    inter = pki.make_ca("Test Vendor Device CA", "Test Vendor", issuer=root)
    ak = pki.make_attestation_key("Test HSM AK", "Test Vendor", inter)
    t_root = pki.make_ca("Test Target Root", "Target Vendor")
    t_int = pki.make_ca("Test Target Device CA", "Target Vendor", issuer=t_root)
    t_ak = pki.make_attestation_key("Test Target AK", "Target Vendor", t_int)
    kek = mlkem.MLKEM1024PrivateKey.generate()
    kek_ev = profile.build_kek_evidence(kek.public_key(), KEK_ID, Signer(t_ak.key, t_ak.cert), [t_int.cert])
    migrated = keys.pkcs8_der(mldsa.MLDSA44PrivateKey.generate())
    return Material(root, inter, ak, t_root, t_int, t_ak, kek, kek_ev, migrated, dict(PLATFORM), os.urandom(32))
