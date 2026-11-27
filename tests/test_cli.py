"""End-to-end through the command line, following docs/packem/packem_overview.txt."""

import pytest

from packem.cli import main


def test_examples_set_reproduces(tmp_path, capsys):
    d = tmp_path / "ex"
    assert main(["examples", str(d)]) == 0
    names = {p.name for p in d.iterdir()}
    assert {"packem.pem", "kek-evidence.pem", "kek.key", "packem-report-target-hsm.txt", "README.md"} <= names
    capsys.readouterr()

    assert main(["verify-kek", str(d / "kek-evidence.pem"), "--trust-anchor", str(d / "target-root-ca.crt"),
                 "--require-device-bound", "--require-platform"]) == 0
    out = capsys.readouterr().out
    assert "platform hwserial     : TGT-" in out
    assert "Evidence(KEK) VALID" in out
    assert "device-bound   : true" in out

    assert main(["verify", str(d / "packem.pem"), "--trust-anchor", str(d / "source-root-ca.crt")]) == 0
    assert "payload not decrypted" in capsys.readouterr().out

    out_key = tmp_path / "imported.key"
    assert main(["verify", str(d / "packem.pem"), "--trust-anchor", str(d / "source-root-ca.crt"),
                 "--kek-key", str(d / "kek.key"), "--out-key", str(out_key)]) == 0
    assert "VALID (decrypted, key binding verified)" in capsys.readouterr().out
    assert out_key.read_bytes() == (d / "migrating-key.key").read_bytes()


def test_manual_flow(tmp_path, capsys):
    d = tmp_path / "ex"
    main(["examples", str(d)])
    # TargetHSM: new KEK + Evidence(KEK)
    assert main(["kek-evidence", "--kek-id", "kek-2", "--out-kek-key", str(tmp_path / "kek2.key"),
                 "--ak-key", str(d / "target-ak.key"), "--ak-cert", str(d / "target-ak.crt"),
                 "--chain", str(d / "target-device-ca.crt"), "--platform", str(d / "target-platform.json"),
                 "--out", str(tmp_path / "kek2-evidence.pem")]) == 0
    # SourceHSM: generate, verifying Evidence(KEK) itself
    msg = tmp_path / "m.pem"
    assert main(["generate", "--key", str(d / "migrating-key.key"), "--key-id", "k-1",
                 "--recipient-evidence", str(tmp_path / "kek2-evidence.pem"),
                 "--kek-trust-anchor", str(d / "target-root-ca.crt"), "--require-device-bound",
                 "--ak-key", str(d / "source-ak.key"), "--ak-cert", str(d / "source-ak.crt"),
                 "--chain", str(d / "source-device-ca.crt"), "--platform", str(d / "source-platform.json"),
                 "--nonce", "00112233", "--out", str(msg)]) == 0
    capsys.readouterr()
    # TargetHSM: verify with policy
    assert main(["verify", str(msg), "--trust-anchor", str(d / "source-root-ca.crt"),
                 "--kek-key", str(tmp_path / "kek2.key"), "--nonce", "00112233", "--min-fips-level", "3",
                 "--min-cc-eal", "4", "--cc-scheme", "CCRA:2022", "--require-cc-boot",
                 "--expect-key", str(d / "migrating-key.spki.pem"), "--expect-platform", "hwserial=SRC-0001",
                 "--expect-platform", "fipslevel=3",
                 "--allow-purpose", "sign", "--mldsa87-only"]) == 0
    # wrong nonce -> invalid, exit 1
    assert main(["verify", str(msg), "--trust-anchor", str(d / "source-root-ca.crt"), "--nonce", "ff"]) == 1
    assert "INVALID (PolicyError)" in capsys.readouterr().out
    # dump works for both kinds of files
    assert main(["dump", str(msg)]) == 0
    assert main(["dump", str(tmp_path / "kek2-evidence.pem")]) == 0


def test_spec_includes(tmp_path, capsys):
    d = tmp_path / "examples"
    spec = tmp_path / "spec.md"
    spec.write_text("A\n~~~\n{::include examples/packem.txt}\n~~~\nB\n")
    assert main(["examples", str(d), "--spec", str(spec)]) == 0
    assert "all 1 included examples exist" in capsys.readouterr().out
    before = spec.read_text()
    from packem.examples import check_spec
    assert check_spec(spec, d) == ["packem.txt"]
    assert spec.read_text() == before  # the spec is never modified
    spec.write_text("~~~\n{::include examples/missing.txt}\n~~~\n")
    with pytest.raises(FileNotFoundError):
        check_spec(spec, d)


def test_real_spec_includes_exist():
    from pathlib import Path

    from packem.examples import check_spec
    root = Path(__file__).resolve().parent.parent / "docs" / "packem"
    assert len(check_spec(root / "packem-spec.md", root / "examples")) == 10
