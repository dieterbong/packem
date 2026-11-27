"""Generate the sample data used in the PACKeM specification's examples.

The example run follows docs/packem/packem_overview.txt step by step and writes
every intermediate object, so readers can reproduce each verification.

All keys are derived from fixed, public seeds (SHA-256 of a label), so SPKIs and
key identifiers are stable across regenerations. Signatures (ML-DSA is hedged),
ML-KEM encapsulations, GCM nonces, certificate serial numbers and validity
dates change on every run. THE EXAMPLE KEYS ARE PUBLIC: never use them for
anything real.
"""

import datetime as dt
import re
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

from packem import artifact, evidence, keys, pki, profile

SEED_PREFIX = "PACKeM example v1 / "

KEK_UUID = "6f1d2c3b-8a47-4e0f-9b3e-2d5c7a9e1f04"
KEY_UUID = "3f0c2a8e-5b1d-4c7e-9a10-6d2f8b4e7c11"

SOURCE_PLATFORM = {
    "hwserial": "SRC-0001",
    "fipsboot": True,
    "fipsver": "FIPS 140-3",
    "fipslevel": 3,
    "fipsmodule": "Example Source HSM Cryptographic Module v1.0",
    "ccmoduleid": "Example Source HSM v1.0",
    "ccboot": True,
    "ccscheme": "CCRA:2022",
    "ccrequirement": "EN 419 221-5:2018",
    "cceallevel": "EAL4+ALC_FLR.2,AVA_VAN.5",
}
TARGET_PLATFORM = {
    "hwserial": "TGT-0002",
    "fipsboot": True,
    "fipsver": "FIPS 140-3",
    "fipslevel": 3,
    "fipsmodule": "Example Target HSM Cryptographic Module v2.1",
    "ccmoduleid": "Example Target HSM v2.1",
    "ccboot": True,
    "ccscheme": "CCRA:2022",
    "ccrequirement": "EN 419 221-5:2018",
    "cceallevel": "EAL4+ALC_FLR.2,AVA_VAN.5",
}


def seed(label: str, length: int = 32) -> bytes:
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(f"{SEED_PREFIX}{label}/{counter}".encode()).digest()
        counter += 1
    return out[:length]


def _mldsa87(label):
    return mldsa.MLDSA87PrivateKey.from_seed_bytes(seed(label))


def _ca(label: str, cn: str, org: str, issuer: pki.Issued | None, now) -> pki.Issued:
    return pki.make_ca(cn, org, issuer=issuer, now=now, key=_mldsa87(label))


def _ak(label: str, cn: str, org: str, issuer: pki.Issued, now) -> pki.Issued:
    return pki.make_attestation_key(cn, org, issuer, now=now, key=_mldsa87(label))


@dataclass
class ExampleSet:
    source_root: pki.Issued
    source_ca: pki.Issued
    source_ak: pki.Issued
    target_root: pki.Issued
    target_ca: pki.Issued
    target_ak: pki.Issued
    kek: object
    migrating_key: object
    kek_evidence: bytes
    packem: bytes


def build(now: dt.datetime | None = None) -> ExampleSet:
    now = (now or dt.datetime.now(dt.UTC)).replace(microsecond=0)
    # Two independent vendors: the source HSM vendor and the target HSM vendor.
    s_root = _ca("source/root", "Example Source Vendor Root CA", "Example Source HSM Vendor", None, now)
    s_ca = _ca("source/device-ca", "Example Source Vendor Device CA", "Example Source HSM Vendor", s_root, now)
    s_ak = _ak("source/ak", "Source HSM SRC-0001 Attestation Key", "Example Source HSM Vendor", s_ca, now)
    t_root = _ca("target/root", "Example Target Vendor Root CA", "Example Target HSM Vendor", None, now)
    t_ca = _ca("target/device-ca", "Example Target Vendor Device CA", "Example Target HSM Vendor", t_root, now)
    t_ak = _ak("target/ak", "Target HSM TGT-0002 Attestation Key", "Example Target HSM Vendor", t_ca, now)

    # 1-2. ImportingOperator: create KEK on the TargetHSM; obtain Evidence(KEK).
    kek = mlkem.MLKEM1024PrivateKey.from_seed_bytes(seed("target/kek", 64))
    kek_ev = profile.build_kek_evidence(
        kek.public_key(), KEK_UUID, evidence.Signer(t_ak.key, t_ak.cert), [t_ca.cert],
        platform=TARGET_PLATFORM, timestamp=now)

    # 4. ExportingOperator verifies Evidence(KEK) against the target vendor's root.
    kek_info = profile.verify_kek_evidence(kek_ev, [t_root.cert], at=now, require_device_bound=True,
                                           require_platform=True)

    # 5. SourceHSM: GeneratePACKeM(UUID_KeyS, Evidence(KEK)).
    migrated = mldsa.MLDSA44PrivateKey.from_seed_bytes(seed("source/migrated-key"))
    msg = profile.generate(
        keys.pkcs8_der(migrated), KEY_UUID, evidence.Signer(s_ak.key, s_ak.cert), kek_info.recipient,
        intermediates=[s_ca.cert], platform=SOURCE_PLATFORM, purposes=("sign",), timestamp=now,
        key_claims={"sensitive": True, "expiry": (now + dt.timedelta(days=3 * 365)).replace(microsecond=0)})
    return ExampleSet(s_root, s_ca, s_ak, t_root, t_ca, t_ak, kek, migrated, kek_ev, msg)


def _pem_key(k) -> bytes:
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                           serialization.NoEncryption())


def _pem_cert(c) -> bytes:
    return c.public_bytes(serialization.Encoding.PEM)


def write(out_dir: str | Path, ex: ExampleSet | None = None) -> list[Path]:
    """Build (if needed) and write the example set. Returns the written paths."""
    ex = ex or build()
    d = Path(out_dir)
    d.mkdir(parents=True, exist_ok=True)
    files: dict[str, bytes] = {
        "source-root-ca.crt": _pem_cert(ex.source_root.cert),
        "source-device-ca.crt": _pem_cert(ex.source_ca.cert),
        "source-ak.crt": _pem_cert(ex.source_ak.cert),
        "source-ak.key": _pem_key(ex.source_ak.key),
        "source-platform.json": json.dumps(SOURCE_PLATFORM, indent=2).encode() + b"\n",
        "migrating-key.key": _pem_key(ex.migrating_key),
        "migrating-key.spki.pem": keys.to_pem(keys.spki_der(ex.migrating_key.public_key()), "PUBLIC KEY"),
        "target-root-ca.crt": _pem_cert(ex.target_root.cert),
        "target-device-ca.crt": _pem_cert(ex.target_ca.cert),
        "target-ak.crt": _pem_cert(ex.target_ak.cert),
        "target-ak.key": _pem_key(ex.target_ak.key),
        "target-platform.json": json.dumps(TARGET_PLATFORM, indent=2).encode() + b"\n",
        "kek.key": _pem_key(ex.kek),
        "kek.spki.pem": keys.to_pem(keys.spki_der(ex.kek.public_key()), "PUBLIC KEY"),
        "kek-evidence.pem": keys.to_pem(ex.kek_evidence, evidence.PEM_LABEL),
        "kek-evidence.txt": (evidence.format_evidence(evidence.parse_evidence(ex.kek_evidence)) + "\n").encode(),
        "packem.pem": keys.to_pem(ex.packem, artifact.PEM_LABEL),
        "packem.der": ex.packem,
        "packem.txt": (artifact.format_artifact(artifact.inspect_artifact(ex.packem)) + "\n").encode(),
    }
    r_visible = profile.examine(ex.packem, [ex.source_root.cert])
    r_full = profile.examine(ex.packem, [ex.source_root.cert], kek_private_key=ex.kek)
    if not (r_visible.valid and r_full.valid):
        raise RuntimeError(f"generated example does not verify: {r_full.error or r_visible.error}")
    files["packem-report-importing-operator.txt"] = (r_visible.format() + "\n").encode()
    files["packem-report-target-hsm.txt"] = (r_full.format() + "\n").encode()
    files["README.md"] = _README.encode()
    written = []
    for name, data in files.items():
        (d / name).write_bytes(data)
        written.append(d / name)
    return written


_README = """# PACKeM example data

Generated by `packem examples <dir>` (src/packem/examples.py). It follows the flow in
`docs/packem/packem_overview.txt`. **All private keys here are public test keys.**

| Step | Who | Output |
|---|---|---|
| 1-2 | TargetHSM (for ImportingOperator) | `kek.key`, `kek.spki.pem`, `kek-evidence.pem` (+ `kek-evidence.txt`) |
| 4 | ExportingOperator | verifies `kek-evidence.pem` against `target-root-ca.crt` and checks that the KEK is `device-bound` |
| 5 | SourceHSM | `packem.pem` / `packem.der` (+ `packem.txt`) from `migrating-key.key` |
| 6 | ImportingOperator | `packem-report-importing-operator.txt` (no KEK needed) |
| 7 | TargetHSM | `packem-report-target-hsm.txt` (decrypted with `kek.key`) |

Reproduce:

    packem verify-kek kek-evidence.pem --trust-anchor target-root-ca.crt --require-device-bound --require-platform
    packem verify packem.pem --trust-anchor source-root-ca.crt
    packem verify packem.pem --trust-anchor source-root-ca.crt --min-fips-level 3 --min-cc-eal 4 --cc-scheme CCRA:2022
    packem verify packem.pem --trust-anchor source-root-ca.crt --expect-key migrating-key.spki.pem --expect-platform hwserial=SRC-0001
    packem verify packem.pem --trust-anchor source-root-ca.crt --kek-key kek.key --out-key imported.key

Keys are derived from fixed seeds (stable SPKIs); signatures, encapsulations, nonces,
serial numbers and dates change on every regeneration.
"""


_INCLUDE = re.compile(r"^\{::include(?:-fold|-fold70)? (?P<path>[^}\s]+)\}\s*$", re.M)


def check_spec(spec_path: str | Path, examples_dir: str | Path) -> list[str]:
    """Check that every example the spec includes exists in examples_dir.

    The spec embeds the samples with kramdown-rfc ``{::include examples/NAME}`` lines
    (paths relative to the spec's directory), so regenerating the samples does not
    modify the spec. Returns the included file names; raises FileNotFoundError if one
    is not part of the generated set.
    """
    spec = Path(spec_path)
    d = Path(examples_dir)
    names = []
    for m in _INCLUDE.finditer(spec.read_text()):
        target = (spec.parent / m.group("path")).resolve()
        if target.parent != d.resolve():
            continue  # an include that is not a sample
        if not target.exists():
            raise FileNotFoundError(f"example file {target} included by the spec does not exist")
        names.append(target.name)
    return names
