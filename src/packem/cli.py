"""packem — reference implementation for the PACKeM format.

Commands follow docs/packem/packem_overview.txt:

  examples DIR        generate the complete sample data set used by the specification
  kek-evidence        (TargetCM) create an import KEK and Evidence(KEK)
  verify-kek          (ExportingOperator) verify Evidence(KEK)
  generate            (SourceCM) GeneratePACKeM(UUID_KeyS, Evidence(KEK))
  verify              (ImportingOperator / TargetCM) verify and report a PACKeM message
  dump                pretty-print a PACKeM message or an Evidence file
  nonce               generate a random nonce (optional freshness mechanism)
"""

import argparse
import datetime as dt
import json
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mlkem

from packem import __version__, artifact, evidence, examples, keys, oids, pki, profile
from packem.errors import FormatError, PackemError

# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------


def _read(path: str) -> bytes:
    return Path(path).read_bytes()


def _write(path, data: bytes, private: bool = False) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    if private:
        os.chmod(p, 0o600)


def _nonce(value: str | None) -> bytes | None:
    if not value:
        return None
    if value.startswith("@"):
        value = Path(value[1:]).read_text().strip()
    try:
        return bytes.fromhex(value)
    except ValueError:
        raise FormatError("nonce must be hex (or @file containing hex)") from None


def _certs(paths: list[str] | None) -> list:
    out = []
    for p in paths or []:
        out.extend(pki.load_certificates(_read(p)))
    return out


def _json(path: str | None) -> dict | None:
    return json.loads(_read(path)) if path else None


def _at(value: str | None):
    return dt.datetime.fromisoformat(value) if value else None


def _signer(a) -> evidence.Signer:
    return evidence.Signer(keys.load_private_key(_read(a.ak_key)), pki.load_certificates(_read(a.ak_cert))[0],
                           sid=a.sid)


def _ts(a):
    return None if a.no_timestamp else dt.datetime.now(dt.UTC)


# --------------------------------------------------------------------------
# commands
# --------------------------------------------------------------------------


def cmd_examples(a) -> int:
    for p in examples.write(a.dir):
        print(p)
    if a.spec:
        names = examples.check_spec(a.spec, a.dir)
        print(f"{a.spec}: all {len(names)} included examples exist")
    return 0


def cmd_kek_evidence(a) -> int:
    if a.kek_key:
        kek = keys.load_private_key(_read(a.kek_key))
    else:
        kek = mlkem.MLKEM1024PrivateKey.generate()
        _write(a.out_kek_key, kek.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                serialization.NoEncryption()), private=True)
        print(f"new ML-KEM-1024 KEK written to {a.out_kek_key}")
    der = profile.build_kek_evidence(kek.public_key(), a.kek_id, _signer(a), _certs(a.chain),
                                     platform=_json(a.platform), nonce=_nonce(a.nonce), timestamp=_ts(a))
    _write(a.out, keys.to_pem(der, evidence.PEM_LABEL))
    print(f"Evidence(KEK) written to {a.out}")
    return 0


def _device_bound_text(value) -> str:
    if value is True:
        return "true (KEK bound to the TargetCM)"
    state = "false" if value is False else "absent"
    return f"{state} (WARNING: the KEK, and so the migrating key, could leave the TargetCM)"


def cmd_verify_kek(a) -> int:
    der = keys.read_der(_read(a.evidence), evidence.PEM_LABEL)
    info = profile.verify_kek_evidence(der, _certs(a.trust_anchor), _certs(a.cert), _at(a.at), _nonce(a.nonce),
                                       require_device_bound=a.require_device_bound,
                                       require_platform=a.require_platform,
                                       expected_identifier=a.kek_id)
    print("Evidence(KEK) VALID")
    print(f"  KEK identifier : {', '.join(info.identifiers) or 'not reported'}")
    print(f"  KEM            : {oids.name_of(info.kem.oid)}")
    print(f"  device-bound   : {_device_bound_text(info.device_bound)}")
    if info.platform:
        for name, value in info.platform.items():
            print(f"  platform {name:<13}: {value}")
    else:
        print("  platform       : absent (WARNING: the TargetCM cannot be identified)")
    print(f"  rid (SKI)      : {keys.key_identifier(info.spki).hex()}")
    for s in info.evidence.signers:
        print(f"  attested by    : {s.certificate.subject.rfc4514_string()} ({oids.name_of(s.algorithm)})")
    if a.verbose:
        print(evidence.format_evidence(info.evidence.evidence, indent="  "))
    return 0


def cmd_generate(a) -> int:
    oak = keys.read_der(_read(a.key), "PRIVATE KEY")
    if a.recipient_evidence:
        der = keys.read_der(_read(a.recipient_evidence), evidence.PEM_LABEL)
        if a.kek_trust_anchor:
            info = profile.verify_kek_evidence(der, _certs(a.kek_trust_anchor),
                                               expected_nonce=_nonce(a.kek_nonce),
                                               require_device_bound=a.require_device_bound,
                                               require_platform=a.require_platform,
                                               expected_identifier=a.kek_id)
            if not info.platform:
                print("warning: Evidence(KEK) has no platform element; "
                      "the TargetCM cannot be identified", file=sys.stderr)
            if info.device_bound is not True:
                print("warning: Evidence(KEK) does not report the KEK as device-bound; "
                      "the migrating key could leave the TargetCM with the KEK", file=sys.stderr)
            recipient = info.recipient
        else:
            print("warning: Evidence(KEK) not verified (no --kek-trust-anchor); "
                  "the ExportingOperator must have verified it", file=sys.stderr)
            ev = evidence.parse_evidence(der)
            if len(ev.key_elements) != 1:
                raise FormatError("Evidence(KEK) must describe exactly one key")
            spki = ev.key_elements[0].value(oids.ID_EVIDENCE_CLAIM_KEY_BY_NAME["spki"])
            recipient = artifact.Recipient.from_public_key(keys.load_public_key(spki))
    else:
        recipient = artifact.Recipient.from_public_key(keys.load_public_key(_read(a.recipient_pub)))
    der = profile.generate(
        oak, a.key_id, _signer(a), recipient, intermediates=_certs(a.chain), platform=_json(a.platform),
        purposes=tuple(a.purpose or profile.DEFAULT_PURPOSES), nonce=_nonce(a.nonce), timestamp=_ts(a),
        key_claims=_json(a.key_claims))
    _write(a.out, der if a.der else keys.to_pem(der, artifact.PEM_LABEL))
    print(f"PACKeM message written to {a.out} ({len(der)} bytes DER)")
    return 0


def _claim_value(text: str):
    if text in ("true", "false"):
        return text == "true"
    return int(text) if text.isdigit() else text


def _expected_platform(items: list[str] | None) -> dict | None:
    if not items:
        return None
    out = {}
    for item in items:
        name, sep, value = item.partition("=")
        if not sep:
            raise SystemExit(f"--expect-platform expects NAME=VALUE, got {item!r}")
        out[name] = _claim_value(value)
    return out


def cmd_verify(a) -> int:
    der = keys.read_der(_read(a.message), artifact.PEM_LABEL)
    policy = profile.Policy(
        expected_nonce=_nonce(a.nonce),
        require_nonce=a.require_nonce,
        min_fips_level=a.min_fips_level,
        require_fips_boot=a.require_fips_boot,
        require_cc_boot=a.require_cc_boot,
        accepted_cc_schemes=frozenset(a.cc_scheme) if a.cc_scheme else None,
        accepted_cc_requirements=frozenset(a.cc_requirement) if a.cc_requirement else None,
        min_cc_eal_level=a.min_cc_eal,
        allowed_purposes=frozenset(a.allow_purpose) if a.allow_purpose else None,
        expected_key_spki=keys.spki_der(keys.load_public_key(_read(a.expect_key))) if a.expect_key else None,
        expected_platform=_expected_platform(a.expect_platform),
        expected_key_identifier=a.expect_key_id,
        reject_expired=a.reject_expired,
        reject_ukm=a.reject_ukm,
        accepted_signature_algorithms=(frozenset({oids.ID_ML_DSA_87}) if a.mldsa87_only
                                       else keys.SUPPORTED_SIGNATURE_ALGORITHMS),
    )
    kek = keys.load_private_key(_read(a.kek_key)) if a.kek_key else None
    r = profile.examine(der, _certs(a.trust_anchor), policy, kek, extra_certificates=_certs(a.cert), at=_at(a.at))
    print(r.format())
    if r.valid and a.out_key:
        if not r.decrypted:
            raise FormatError("--out-key requires --kek-key")
        _write(a.out_key, keys.to_pem(r.one_asymmetric_key, "PRIVATE KEY"), private=True)
        print(f"\nimported key written to {a.out_key}")
    return 0 if r.valid else 1


def cmd_dump(a) -> int:
    data = _read(a.file)
    label = next((lbl for lbl, _ in keys.pem_blocks(data)), None) if b"-----BEGIN" in data else None
    der = keys.read_der(data)
    if label == evidence.PEM_LABEL:
        print(evidence.format_evidence(evidence.parse_evidence(der)))
        return 0
    print(artifact.format_artifact(artifact.inspect_artifact(der)))
    return 0


def cmd_nonce(a) -> int:
    n = os.urandom(a.length).hex()
    if a.out:
        _write(a.out, (n + "\n").encode())
    print(n)
    return 0


# --------------------------------------------------------------------------
# parser
# --------------------------------------------------------------------------


def _signer_args(s):
    s.add_argument("--ak-key", required=True, help="attestation key (PKCS#8)")
    s.add_argument("--ak-cert", required=True, help="attestation key certificate")
    s.add_argument("--chain", action="append", help="intermediate CA certificate(s) to embed")
    s.add_argument("--sid", choices=["certificate", "spki", "keyid"], default="certificate")
    s.add_argument("--platform", help="JSON file with platform claims (optional)")
    s.add_argument("--nonce", help="hex nonce for the transaction element, or @file (optional)")
    s.add_argument("--no-timestamp", action="store_true")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="packem", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=f"packem {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("examples", help="generate the specification's sample data")
    s.add_argument("dir")
    s.add_argument("--spec", help="also check that every {::include} of the spec refers to a generated file")
    s.set_defaults(func=cmd_examples)

    s = sub.add_parser("kek-evidence", help="(TargetCM) create an import KEK and Evidence(KEK)")
    s.add_argument("--kek-id", required=True, help="KEK identifier (UUID_KEK)")
    g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("--kek-key", help="existing ML-KEM private key")
    g.add_argument("--out-kek-key", help="create a new ML-KEM-1024 KEK and write it here")
    _signer_args(s)
    s.add_argument("--out", required=True)
    s.set_defaults(func=cmd_kek_evidence)

    s = sub.add_parser("verify-kek", help="(ExportingOperator) verify Evidence(KEK)")
    s.add_argument("evidence")
    s.add_argument("--trust-anchor", action="append", required=True, help="target vendor root(s)")
    s.add_argument("--cert", action="append", help="extra certificates (AK cert when sid is keyId/SPKI)")
    s.add_argument("--nonce", help="expected nonce, Nonce_KEK (hex or @file)")
    s.add_argument("--kek-id", help="expected KEK identifier (UUID_KEK); an identifier claim, if present, must match")
    s.add_argument("--require-device-bound", action="store_true",
                   help="policy: the KEK must be reported device-bound=true")
    s.add_argument("--require-platform", action="store_true",
                   help="policy: Evidence(KEK) must have a platform element")
    s.add_argument("--at", help="validation time (ISO 8601), default now")
    s.add_argument("-v", "--verbose", action="store_true")
    s.set_defaults(func=cmd_verify_kek)

    s = sub.add_parser("generate", help="(SourceCM) build a PACKeM message")
    s.add_argument("--key", required=True, help="sensitive key to migrate: a private key (PKCS#8 PEM/DER)")
    s.add_argument("--key-id", required=True, help="key identifier claim (UUID_KeyS)")
    s.add_argument("--purpose", action="append", help="key purpose (repeatable; default: sign)")
    s.add_argument("--key-claims", help="JSON with extra key claims, e.g. {\"sensitive\": true}")
    g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("--recipient-evidence", help="Evidence(KEK) of the TargetCM")
    g.add_argument("--recipient-pub", help="KEK public key (SPKI) when no Evidence(KEK) is used")
    s.add_argument("--kek-trust-anchor", action="append", help="verify Evidence(KEK) against these roots")
    s.add_argument("--kek-nonce", help="(with --kek-trust-anchor) expected Nonce_KEK in Evidence(KEK) (hex or @file)")
    s.add_argument("--kek-id", help="(with --kek-trust-anchor) expected UUID_KEK; an identifier claim, if present, "
                                    "must match")
    s.add_argument("--require-device-bound", action="store_true",
                   help="policy (with --kek-trust-anchor): the KEK must be reported device-bound=true")
    s.add_argument("--require-platform", action="store_true",
                   help="policy (with --kek-trust-anchor): Evidence(KEK) must have a platform element")
    _signer_args(s)
    s.add_argument("--out", required=True)
    s.add_argument("--der", action="store_true", help="write DER instead of PEM")
    s.set_defaults(func=cmd_generate)

    s = sub.add_parser("verify", help="(ImportingOperator/TargetCM) verify and report a PACKeM message")
    s.add_argument("message")
    s.add_argument("--trust-anchor", action="append", required=True, help="source vendor root(s)")
    s.add_argument("--cert", action="append", help="extra certificates (AK cert when sid is keyId/SPKI)")
    s.add_argument("--kek-key", help="KEK private key; omit to check only what is visible")
    s.add_argument("--nonce", help="policy: expected nonce (hex or @file)")
    s.add_argument("--require-nonce", action="store_true", help="policy: a nonce must be present")
    s.add_argument("--min-fips-level", type=int, help="policy: minimum fipslevel (implies fipsboot=true)")
    s.add_argument("--require-fips-boot", action="store_true", help="policy: fipsboot must be true")
    s.add_argument("--require-cc-boot", action="store_true",
                   help="policy: ccboot must be true (Common Criteria certified mode)")
    s.add_argument("--cc-scheme", action="append",
                   help="policy: accepted ccscheme, e.g. 'CCRA:2022' (repeatable; implies ccboot=true)")
    s.add_argument("--cc-requirement", action="append",
                   help="policy: accepted ccrequirement, e.g. 'EN 419 221-5:2018' (repeatable; implies ccboot=true)")
    s.add_argument("--min-cc-eal", type=int, choices=range(1, 8), metavar="N",
                   help="policy: minimum EAL level of cceallevel, 1-7 (implies ccboot=true)")
    s.add_argument("--allow-purpose", action="append", help="policy: allowed key purpose (repeatable)")
    s.add_argument("--reject-ukm", action="store_true",
                   help="policy: reject a message with a ukm in its KEMRecipientInfo (SHOULD be absent; always reported)")
    s.add_argument("--reject-expired", action="store_true",
                   help="policy: reject a Migrating Key with an expiry claim that has passed (verifier's clock)")
    s.add_argument("--expect-key", help="policy: public key (SPKI PEM/DER) of the expected Migrating Key")
    s.add_argument("--expect-key-id", help="expected UUID_KeyS; an identifier claim, if present, must match")
    s.add_argument("--expect-platform", action="append", metavar="NAME=VALUE",
                   help="policy: expected Source CM platform claim, e.g. hwserial=SRC-0001 (repeatable)")
    s.add_argument("--mldsa87-only", action="store_true", help="policy: accept only ML-DSA-87 Evidence signatures")
    s.add_argument("--at", help="validation time (ISO 8601), default now")
    s.add_argument("--out-key", help="write the decrypted sensitive key (PKCS#8 PEM) here")
    s.set_defaults(func=cmd_verify)

    s = sub.add_parser("dump", help="pretty-print a PACKeM message or an Evidence file")
    s.add_argument("file")
    s.set_defaults(func=cmd_dump)

    s = sub.add_parser("nonce", help="generate a random nonce")
    s.add_argument("--length", type=int, default=32)
    s.add_argument("--out")
    s.set_defaults(func=cmd_nonce)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except FormatError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except PackemError as e:
        print(f"REJECTED ({type(e).__name__}): {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
