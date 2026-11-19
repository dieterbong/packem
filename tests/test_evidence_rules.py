"""Draft structure rules enforced on Evidence (draft §5)."""

import pytest

from packem import evidence, oids
from packem.errors import EvidenceError
from packem.evidence import Claim, Element

K = oids.ID_EVIDENCE_CLAIM_KEY_BY_NAME
TXN = oids.ID_EVIDENCE_ELEMENT_TRANSACTION
PLAT = oids.ID_EVIDENCE_ELEMENT_PLATFORM
KEY = oids.ID_EVIDENCE_ELEMENT_KEY


def _verify(material, elements):
    der = evidence.build_evidence(elements, [material.signer], [material.vendor_int.cert])
    return evidence.verify_evidence(der, [material.vendor_root.cert])


def _key(ident="k1", **bools):
    claims = [Claim(K["identifier"], ident)]
    claims += [Claim(K[n.replace("_", "-")], v) for n, v in bools.items()]
    return Element(KEY, claims)


def test_minimal_evidence_ok(material):
    r = _verify(material, [_key()])
    assert r.evidence.transaction.values(evidence.CLAIM_AK_SPKI) == [material.signer.spki]


def test_two_transaction_elements_rejected(material):
    with pytest.raises(EvidenceError, match="more than one transaction"):
        _verify(material, [Element(TXN, [Claim(evidence.CLAIM_NONCE, b"1")]),
                           Element(TXN, [Claim(evidence.CLAIM_NONCE, b"2")]), _key()])


def test_two_platform_elements_rejected(material):
    p = oids.ID_EVIDENCE_CLAIM_PLATFORM_BY_NAME["hwserial"]
    with pytest.raises(EvidenceError, match="more than one platform"):
        _verify(material, [Element(PLAT, [Claim(p, "a")]), Element(PLAT, [Claim(p, "b")])])


def test_duplicate_key_identifier_rejected(material):
    with pytest.raises(EvidenceError, match="same key"):
        _verify(material, [_key("dup"), _key("dup")])


def test_key_without_identifier_rejected(material):
    with pytest.raises(EvidenceError, match="without an identifier"):
        _verify(material, [Element(KEY, [Claim(K["sensitive"], True)])])


def test_repeated_single_valued_claim_rejected(material):
    el = _key()
    el.claims += [Claim(K["sensitive"], True), Claim(K["sensitive"], False)]
    with pytest.raises(EvidenceError, match="repeated"):
        _verify(material, [el])


@pytest.mark.parametrize("name,value", [("local", False), ("extractable", True), ("never_extractable", False)])
def test_device_bound_contradiction_rejected(material, name, value):
    with pytest.raises(EvidenceError, match="device-bound"):
        _verify(material, [_key(device_bound=True, **{name: value})])


def test_device_bound_consistent_ok(material):
    _verify(material, [_key(device_bound=True, local=True, extractable=False, never_extractable=True)])


def test_unknown_claim_type_is_kept_and_ignored(material):
    el = _key()
    el.claims.append(Claim(oids.ID_PACKEM_CLAIM + ".99", bytes.fromhex("0c03616263")))  # UTF8String "abc"
    r = _verify(material, [el])
    assert r.evidence.key_elements[0].value(oids.ID_PACKEM_CLAIM + ".99") == bytes.fromhex("0c03616263")


def test_signer_identifier_modes(material):
    for sid in ("certificate", "spki", "keyid"):
        signer = evidence.Signer(material.ak.key, material.ak.cert, sid=sid)
        der = evidence.build_evidence([_key()], [signer], [material.vendor_int.cert])
        extra = [] if sid == "certificate" else [material.ak.cert]
        r = evidence.verify_evidence(der, [material.vendor_root.cert], extra_certificates=extra)
        assert r.signers[0].certificate == material.ak.cert
