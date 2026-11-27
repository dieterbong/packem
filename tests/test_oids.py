from asn1crypto.core import ObjectIdentifier

from packem import oids


def all_oids() -> dict[str, str]:
    return oids.OID_NAMES


def test_oids_are_unique():
    values = [v for k, v in vars(oids).items() if k.startswith("ID_") and isinstance(v, str)]
    for k, v in vars(oids).items():
        if k.endswith("_BY_NAME"):
            values.extend(v.values())
    assert len(values) == len(set(values))


def test_oids_encode_as_der():
    for oid in all_oids():
        der = ObjectIdentifier(oid).dump()
        assert ObjectIdentifier.load(der).dotted == oid


def test_packem_oids_are_under_pkic_cmwg_arc():
    assert oids.PKIC_CMWG_ROOT == "1.3.6.1.4.1.64279.2.1"
    packem = {k: v for k, v in vars(oids).items() if k.startswith("ID_") and "PACKEM" in k}
    assert packem
    for v in packem.values():
        assert v.startswith(oids.PKIC_CMWG_ROOT + ".")


def test_draft_placeholders_match_appendix_examples():
    # DER bytes taken from the draft's Appendix A examples.
    assert ObjectIdentifier.load(bytes.fromhex("06092b0601050587670000")).dotted == \
        oids.ID_EVIDENCE_ELEMENT_TRANSACTION
    assert ObjectIdentifier.load(bytes.fromhex("06092b06010505070387 67".replace(" ", ""))).dotted == \
        oids.ID_KP_ATTESTATION_KEY


def test_name_of():
    assert oids.name_of(oids.ID_CT_PRIVATE_KEY_INFO) == "id-ct-privateKeyInfo"
    assert oids.name_of(oids.ID_EVIDENCE_CLAIM_KEY_BY_NAME["spki"]) == "id-evidence-claim-key-spki"
    assert oids.name_of("1.2.3") == "1.2.3"
