"""PACKeM message generation and verification, including the binding attacks of docs/PLAN.md §4.2."""

import datetime as dt
import os

import pytest
from asn1crypto import core
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, mlkem

from packem import artifact, evidence, keys, oids, pki, profile
from packem.asn1 import Attribute, Attributes, AuthEnvelopedContentInfo
from packem.errors import BindingError, DecryptionError, EvidenceError, FormatError, PolicyError

KEY_ID = "3f0c2a8e-5b1d-4c7e-9a10-6d2f8b4e7c11"


def _generate(m, oak=None, nonce=None, signer=None, intermediates=None, platform="default", purposes=("sign",),
              recipient=None, key_id=KEY_ID):
    return profile.generate(
        oak or m.migrated_pkcs8, key_id, signer or m.signer, recipient or m.recipient_info,
        intermediates=[m.vendor_int.cert] if intermediates is None else intermediates,
        platform=m.platform if platform == "default" else platform,
        purposes=purposes, nonce=nonce, timestamp=dt.datetime.now(dt.UTC))


def _verify(m, der, kek="kek", anchors=None, **policy):
    return profile.verify(der, anchors or [m.vendor_root.cert], profile.Policy(**policy),
                          m.kek if kek == "kek" else kek)


def _replace_evidence(der: bytes, new_evidence: bytes | None) -> bytes:
    ci = AuthEnvelopedContentInfo.load(der)
    aed = ci["content"].untag().copy()
    attrs = [a for a in aed["auth_attrs"] if a["attr_type"].dotted != oids.ID_AA_PACKEM_EVIDENCE]
    if new_evidence is not None:
        attrs.append(Attribute({"attr_type": oids.ID_AA_PACKEM_EVIDENCE,
                                "attr_values": [core.Any.load(new_evidence)]}))
    aed["auth_attrs"] = Attributes(attrs)
    return AuthEnvelopedContentInfo({"content_type": ci["content_type"].dotted, "content": aed}).dump()


# --------------------------------------------------------------------------
# Evidence(KEK)
# --------------------------------------------------------------------------


def test_kek_evidence_verifies(material):
    info = profile.verify_kek_evidence(material.kek_evidence, [material.target_root.cert])
    assert info.kem.oid == oids.ID_ALG_ML_KEM_1024
    assert info.spki == keys.spki_der(material.kek.public_key())
    assert info.recipient.rid.chosen.native == keys.key_identifier(info.spki)


def test_kek_evidence_wrong_vendor_rejected(material):
    with pytest.raises(EvidenceError, match="no path"):
        profile.verify_kek_evidence(material.kek_evidence, [material.vendor_root.cert])


def test_extractable_kek_rejected(material):
    ev = profile.build_kek_evidence(material.kek.public_key(), "k", evidence.Signer(material.target_ak.key,
                                    material.target_ak.cert), [material.target_int.cert],
                                    protection={"extractable": True})
    with pytest.raises(EvidenceError, match="extractable"):
        profile.verify_kek_evidence(ev, [material.target_root.cert])


def test_kek_extractable_claim_optional(material):
    ev = profile.build_kek_evidence(material.kek.public_key(), "k", evidence.Signer(material.target_ak.key,
                                    material.target_ak.cert), [material.target_int.cert],
                                    protection={"device-bound": True})
    assert profile.verify_kek_evidence(ev, [material.target_root.cert], require_device_bound=True).device_bound


@pytest.mark.parametrize("purposes", [("decapsulate", "sign"), ("decapsulate", "unwrap"), ("unwrap",), ()])
def test_kek_purpose_exactly_decapsulate(material, purposes):
    ev = profile.build_kek_evidence(material.kek.public_key(), "k", evidence.Signer(material.target_ak.key,
                                    material.target_ak.cert), [material.target_int.cert], purposes=purposes)
    with pytest.raises(EvidenceError, match="exactly decapsulate"):
        profile.verify_kek_evidence(ev, [material.target_root.cert])


def test_kek_device_bound(material):
    info = profile.verify_kek_evidence(material.kek_evidence, [material.target_root.cert],
                                       require_device_bound=True)
    assert info.device_bound is True
    signer = evidence.Signer(material.target_ak.key, material.target_ak.cert)
    for protection, expected in (({"sensitive": True}, None), ({"device-bound": False}, False)):
        ev = profile.build_kek_evidence(material.kek.public_key(), "k", signer, [material.target_int.cert],
                                        protection=protection)
        assert profile.verify_kek_evidence(ev, [material.target_root.cert]).device_bound is expected
        with pytest.raises(PolicyError, match="device-bound"):
            profile.verify_kek_evidence(ev, [material.target_root.cert], require_device_bound=True)


def test_kek_platform(material):
    signer = evidence.Signer(material.target_ak.key, material.target_ak.cert)
    with_platform = profile.build_kek_evidence(material.kek.public_key(), "k", signer, [material.target_int.cert],
                                               platform={"hwserial": "TGT-1"})
    info = profile.verify_kek_evidence(with_platform, [material.target_root.cert], require_platform=True)
    assert info.platform == {"hwserial": "TGT-1"}
    # the conftest Evidence(KEK) has no platform element: accepted, unless policy requires one
    assert profile.verify_kek_evidence(material.kek_evidence, [material.target_root.cert]).platform == {}
    with pytest.raises(PolicyError, match="platform"):
        profile.verify_kek_evidence(material.kek_evidence, [material.target_root.cert], require_platform=True)


def test_kek_evidence_requires_kem_key(material):
    with pytest.raises(FormatError):
        profile.build_kek_evidence(mldsa.MLDSA44PrivateKey.generate().public_key(), "k",
                                   evidence.Signer(material.target_ak.key, material.target_ak.cert))


# --------------------------------------------------------------------------
# Happy paths
# --------------------------------------------------------------------------


def test_roundtrip(material):
    der = _generate(material)
    r = _verify(material, der, min_fips_level=3, require_fips_boot=True, allowed_purposes=frozenset({"sign"}),
                accepted_signature_algorithms=frozenset({oids.ID_ML_DSA_87}))
    assert r.valid and r.decrypted
    assert r.one_asymmetric_key == material.migrated_pkcs8
    assert r.purposes == ["sign"]
    assert r.key_identifiers == [KEY_ID]
    assert r.algorithm_profile is artifact.MINIMAL_PACKEM_PROFILE
    assert r.platform["hwserial"] == "SN-0001"
    assert r.derived_attributes()["CKA_SIGN"] is True
    assert r.derived_attributes()["CKA_DECRYPT"] is False


def _key_element_without_identifier(spki: bytes, purpose: str) -> evidence.Element:
    K = oids.ID_EVIDENCE_CLAIM_KEY_BY_NAME
    cap = oids.ID_EVIDENCE_KEY_CAPABILITY_BY_NAME[purpose]
    return evidence.Element(oids.ID_EVIDENCE_ELEMENT_KEY,
                            [evidence.Claim(K["spki"], spki), evidence.Claim(K["purpose"], [cap])])


def test_generated_evidence_always_has_identifier(material):
    # The sample code follows the Evidence draft: an identifier is always generated.
    with pytest.raises(FormatError, match="identifier"):
        _generate(material, key_id=None)
    with pytest.raises(FormatError, match="identifier"):
        profile.build_kek_evidence(material.kek.public_key(), "", material.signer)


def test_verifier_ignores_missing_key_identifier(material):
    # Evidence(Key) without an identifier claim (built by hand) is accepted by the PACKeM verifier.
    el = _key_element_without_identifier(keys.spki_from_pkcs8(material.migrated_pkcs8), "sign")
    ev = evidence.build_evidence([el], [material.signer], [material.vendor_int.cert])
    r = _verify(material, artifact.build_artifact(material.migrated_pkcs8, ev, material.recipient_info))
    assert r.valid and r.decrypted
    assert r.key_identifiers == []
    assert "source identifier (UUID_KeyS) : not reported" in r.format()
    # The generic Evidence check (draft §5.2) still requires it.
    with pytest.raises(EvidenceError, match="identifier"):
        evidence.check_structure(evidence.parse_evidence(ev))


def test_verifier_ignores_missing_kek_identifier(material):
    el = _key_element_without_identifier(keys.spki_der(material.kek.public_key()), "decapsulate")
    signer = evidence.Signer(material.target_ak.key, material.target_ak.cert)
    ev = evidence.build_evidence([el], [signer], [material.target_int.cert])
    info = profile.verify_kek_evidence(ev, [material.target_root.cert])
    assert info.identifiers == []


def test_structure_matches_format(material):
    view = artifact.inspect_artifact(_generate(material))
    artifact.check_packem_framing(view)
    assert view.content_type == oids.ID_CT_PRIVATE_KEY_INFO
    assert view.content_encryption == oids.ID_AES256_GCM
    assert view.gcm_icv_length == 16 and len(view.gcm_nonce) == 12
    (r,) = view.recipients
    assert (r.kem, r.kdf, r.wrap, r.kek_length) == (
        oids.ID_ALG_ML_KEM_1024, oids.ID_ALG_HKDF_WITH_SHA512, oids.ID_AES256_WRAP, 32)
    assert r.rid == "subjectKeyIdentifier " + keys.key_identifier(keys.spki_der(material.kek.public_key())).hex()
    assert evidence.parse_evidence(view.evidence_der).signatures[0].algorithm == oids.ID_ML_DSA_87


def test_minimal_message_no_platform_no_nonce(material):
    r = _verify(material, _generate(material, platform=None))
    assert r.valid and r.platform == {}


def test_visible_without_kek(material):
    """Visibility requirement: the ImportingOperator can verify Evidence(Key) without decrypting."""
    r = profile.examine(_generate(material), [material.vendor_root.cert])
    assert r.valid and not r.decrypted
    assert r.key_identifiers == [KEY_ID]
    assert "payload not decrypted" in r.format()


@pytest.mark.parametrize("make", [
    lambda: ec.generate_private_key(ec.SECP384R1()),
    lambda: mldsa.MLDSA87PrivateKey.generate(),
    lambda: mlkem.MLKEM768PrivateKey.generate(),
])
def test_any_private_key_can_migrate(material, make):
    oak = keys.pkcs8_der(make())
    assert _verify(material, _generate(material, oak=oak)).one_asymmetric_key == oak


def test_ml_kem_768_kek_not_in_algorithm_profile(material):
    kek = mlkem.MLKEM768PrivateKey.generate()
    recipient = artifact.Recipient.from_public_key(kek.public_key())
    with pytest.raises(FormatError, match="no supported algorithm profile"):
        _generate(material, recipient=recipient)
    # A message built outside the algorithm profile is reported as non-conformant.
    ev = profile.build_key_evidence(material.migrated_pkcs8, KEY_ID, material.signer, [material.vendor_int.cert])
    with pytest.raises(FormatError, match="matches no supported algorithm profile.*Minimal PACKeM Profile"):
        _verify(material, artifact.build_artifact(material.migrated_pkcs8, ev, recipient), kek=kek)


def test_device_bound_migrating_key_rejected(material):
    with pytest.raises(FormatError, match="device-bound"):
        profile.generate(material.migrated_pkcs8, KEY_ID, material.signer, material.recipient_info,
                         key_claims={"device-bound": True})
    ev = profile.build_key_evidence(material.migrated_pkcs8, KEY_ID, material.signer, [material.vendor_int.cert],
                                    key_claims={"device-bound": True})
    with pytest.raises(EvidenceError, match="device-bound"):
        _verify(material, artifact.build_artifact(material.migrated_pkcs8, ev, material.recipient_info))


def test_extra_auth_attribute_rejected(material):
    ci = AuthEnvelopedContentInfo.load(_generate(material))
    aed = ci["content"].untag().copy()
    attrs = list(aed["auth_attrs"]) + [Attribute({"attr_type": "1.2.3.4", "attr_values": [core.Any.load(b"\x05\x00")]})]
    aed["auth_attrs"] = Attributes(attrs)
    der = AuthEnvelopedContentInfo({"content_type": ci["content_type"].dotted, "content": aed}).dump()
    with pytest.raises(FormatError, match="unexpected authAttrs"):
        _verify(material, der)


# --------------------------------------------------------------------------
# Binding attacks / tampering
# --------------------------------------------------------------------------


def test_evidence_swap_detected_by_aead_tag(material):
    """Replace Evidence(Key) with another *valid* one: Evidence checks pass, the GCM tag does not."""
    der = _generate(material)
    other = profile.build_key_evidence(material.migrated_pkcs8, KEY_ID, material.signer, [material.vendor_int.cert],
                                       nonce=os.urandom(32))
    r = profile.examine(_replace_evidence(der, other), [material.vendor_root.cert], kek_private_key=material.kek)
    assert [c.name for c in r.checks if c.ok][-1] == "security strength"
    assert isinstance(r.error, DecryptionError) and "authentication failed" in str(r.error)


def test_evidence_stripped_rejected(material):
    with pytest.raises(FormatError, match="exactly one id-aa-packem-evidence"):
        _verify(material, _replace_evidence(_generate(material), None))


def test_key_substitution_detected(material):
    """Attacker pairs a genuine Evidence(Key) with its own key encrypted to the KEK."""
    genuine = artifact.inspect_artifact(_generate(material)).evidence_der
    forged = artifact.build_artifact(keys.pkcs8_der(mldsa.MLDSA44PrivateKey.generate()), genuine,
                                     material.recipient_info)
    with pytest.raises(BindingError):
        _verify(material, forged)


def test_ciphertext_tamper_detected(material):
    der = bytearray(_generate(material))
    ct = artifact.inspect_artifact(bytes(der)).aed["auth_encrypted_content_info"]["encrypted_content"].native
    der[bytes(der).find(ct)] ^= 0x80
    with pytest.raises(DecryptionError, match="authentication failed"):
        _verify(material, bytes(der))


def test_wrong_kek(material):
    with pytest.raises(DecryptionError, match="rid does not designate this KEK"):
        _verify(material, _generate(material), kek=mlkem.MLKEM1024PrivateKey.generate())


def test_kek_sensitive_false_rejected(material):
    ev = profile.build_kek_evidence(material.kek.public_key(), "k", evidence.Signer(material.target_ak.key,
                                    material.target_ak.cert), [material.target_int.cert],
                                    protection={"sensitive": False, "device-bound": True})
    with pytest.raises(EvidenceError, match="not sensitive"):
        profile.verify_kek_evidence(ev, [material.target_root.cert])


def test_kek_identifier_must_be_uuid_kek(material):
    from conftest import KEK_ID
    assert profile.verify_kek_evidence(material.kek_evidence, [material.target_root.cert],
                                       expected_identifier=KEK_ID)
    with pytest.raises(EvidenceError, match="is not UUID_KEK"):
        profile.verify_kek_evidence(material.kek_evidence, [material.target_root.cert],
                                    expected_identifier="00000000-0000-0000-0000-000000000000")


def test_key_identifier_must_be_uuid_keys(material):
    der = _generate(material)
    assert _verify(material, der, expected_key_identifier=KEY_ID).valid
    with pytest.raises(EvidenceError, match="is not UUID_KeyS"):
        _verify(material, der, expected_key_identifier="other-key")


# --------------------------------------------------------------------------
# Trust and policy
# --------------------------------------------------------------------------


def test_untrusted_vendor_rejected(material):
    rogue_root = pki.make_ca("Rogue Root", "Rogue")
    rogue_int = pki.make_ca("Rogue Int", "Rogue", issuer=rogue_root)
    rogue_ak = pki.make_attestation_key("Rogue AK", "Rogue", rogue_int)
    der = _generate(material, signer=evidence.Signer(rogue_ak.key, rogue_ak.cert), intermediates=[rogue_int.cert])
    with pytest.raises(EvidenceError, match="no path"):
        _verify(material, der)


def test_ak_without_attestation_eku_rejected(material):
    b = (x509.CertificateBuilder().subject_name(material.ak.cert.subject).issuer_name(material.vendor_int.cert.subject)
         .public_key(material.ak.key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(material.ak.cert.not_valid_before_utc).not_valid_after(material.ak.cert.not_valid_after_utc)
         .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True))
    cert = b.sign(material.vendor_int.key, None)
    with pytest.raises(EvidenceError, match="ExtendedKeyUsage"):
        _verify(material, _generate(material, signer=evidence.Signer(material.ak.key, cert)))


def test_expired_validation_time_rejected(material):
    with pytest.raises(EvidenceError, match="not valid at"):
        profile.verify(_generate(material), [material.vendor_root.cert], profile.Policy(), material.kek,
                       at=dt.datetime.now(dt.UTC) + dt.timedelta(days=4000))


def test_ecdsa_ak_accepted_by_format_rejected_by_mldsa87_policy(material):
    root = pki.make_ca("EC Root", "EC Vendor")
    ec_key = ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder().subject_name(x509.Name.from_rfc4514_string("CN=EC AK"))
            .issuer_name(root.cert.subject).public_key(ec_key.public_key()).serial_number(1)
            .not_valid_before(material.ak.cert.not_valid_before_utc).not_valid_after(material.ak.cert.not_valid_after_utc)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([x509.ObjectIdentifier(oids.ID_KP_ATTESTATION_KEY)]), critical=True)
            .sign(root.key, None))
    der = _generate(material, signer=evidence.Signer(ec_key, cert), intermediates=[])
    assert _verify(material, der, anchors=[root.cert]).valid
    with pytest.raises(EvidenceError, match="not acceptable"):
        _verify(material, der, anchors=[root.cert], accepted_signature_algorithms=frozenset({oids.ID_ML_DSA_87}))


def test_nonce_policy(material):
    der = _generate(material, nonce=material.nonce)
    assert _verify(material, der, expected_nonce=material.nonce).valid
    with pytest.raises(PolicyError, match="nonce"):
        _verify(material, der, expected_nonce=os.urandom(32))
    with pytest.raises(PolicyError, match="no nonce"):
        _verify(material, _generate(material), require_nonce=True)


def test_fips_level_policy(material):
    with pytest.raises(PolicyError, match="FIPS level"):
        _verify(material, _generate(material), min_fips_level=4)


def test_fips_boot_policy(material):
    der = _generate(material, platform={**material.platform, "fipsboot": False})
    with pytest.raises(PolicyError, match="FIPS mode"):
        _verify(material, der, require_fips_boot=True)


def test_fips_level_requires_fips_boot(material):
    der = _generate(material, platform={**material.platform, "fipsboot": False})
    with pytest.raises(PolicyError, match="FIPS mode"):
        _verify(material, der, min_fips_level=1)


def test_cc_policy(material):
    der = _generate(material)
    r = _verify(material, der, require_cc_boot=True, accepted_cc_schemes=frozenset({"CCRA:2022"}),
                accepted_cc_requirements=frozenset({"EN 419 221-5:2018"}), min_cc_eal_level=4)
    assert "cceallevel>=EAL4" in [c for c in r.checks if c.name == "policy"][0].detail
    with pytest.raises(PolicyError, match="EAL5"):
        _verify(material, der, min_cc_eal_level=5)
    with pytest.raises(PolicyError, match="scheme"):
        _verify(material, der, accepted_cc_schemes=frozenset({"EUCC"}))
    with pytest.raises(PolicyError, match="requirement"):
        _verify(material, der, accepted_cc_requirements=frozenset({"EN 419 241-2:2019"}))


@pytest.mark.parametrize("policy", [dict(require_cc_boot=True), dict(min_cc_eal_level=1),
                                    dict(accepted_cc_schemes=frozenset({"CCRA:2022"}))])
def test_cc_criteria_require_cc_boot(material, policy):
    der = _generate(material, platform={**material.platform, "ccboot": False})
    with pytest.raises(PolicyError, match="ccboot"):
        _verify(material, der, **policy)


def test_parse_eal():
    assert profile.parse_eal("EAL4") == (4, ())
    assert profile.parse_eal("EAL4+ALC_FLR.2,AVA_VAN.5") == (4, ("ALC_FLR.2", "AVA_VAN.5"))
    for bad in ("EAL8", "EAL4+", "eal4", "EAL4+ALC_FLR", "4"):
        with pytest.raises(PolicyError):
            profile.parse_eal(bad)


def test_security_strength_of_keys():
    assert keys.security_strength(keys.spki_der(mldsa.MLDSA44PrivateKey.generate().public_key())) == 128
    assert keys.security_strength(keys.spki_der(mldsa.MLDSA87PrivateKey.generate().public_key())) == 256
    assert keys.security_strength(keys.spki_der(ec.generate_private_key(ec.SECP384R1()).public_key())) == 192
    assert keys.security_strength(keys.spki_der(mlkem.MLKEM1024PrivateKey.generate().public_key())) == 256


def test_profile_not_weaker_than_migrating_key(material):
    import dataclasses
    weak = dataclasses.replace(artifact.MINIMAL_PACKEM_PROFILE, name="Weak Test Profile", security_strength=128)
    strong_key = keys.spki_der(mldsa.MLDSA87PrivateKey.generate().public_key())
    with pytest.raises(FormatError, match="weaker than the Migrating Key"):
        artifact.check_security_strength(weak, strong_key)
    assert "not checked" not in artifact.check_security_strength(weak, keys.spki_der(
        mldsa.MLDSA44PrivateKey.generate().public_key()))
    # the Minimal PACKeM Profile (256 bits) carries any key
    assert ">=" in artifact.check_security_strength(artifact.MINIMAL_PACKEM_PROFILE, strong_key)
    r = _verify(material, _generate(material))
    assert any(c.name == "security strength" and c.ok for c in r.checks)


def test_expected_source_policy(material):
    der = _generate(material)
    spki = keys.spki_from_pkcs8(material.migrated_pkcs8)
    r = _verify(material, der, expected_key_spki=spki, expected_platform={"hwserial": "SN-0001"})
    assert "expected key" in [c for c in r.checks if c.name == "policy"][0].detail
    other = keys.spki_der(mldsa.MLDSA44PrivateKey.generate().public_key())
    with pytest.raises(PolicyError, match="expected Migrating Key"):
        _verify(material, der, expected_key_spki=other)
    with pytest.raises(PolicyError, match="expected Source CM"):
        _verify(material, der, expected_platform={"hwserial": "SN-9999"})


def _generate_with_claims(m, key_claims):
    return profile.generate(m.migrated_pkcs8, KEY_ID, m.signer, m.recipient_info, intermediates=[m.vendor_int.cert],
                            platform=m.platform, key_claims=key_claims, timestamp=dt.datetime.now(dt.UTC))


def test_attribute_carry_over(material):
    expiry = dt.datetime(2030, 6, 1, 12, 0, tzinfo=dt.UTC)
    r = _verify(material, _generate_with_claims(material, {"sensitive": True, "extractable": False,
                                                           "expiry": expiry}))
    attrs = r.derived_attributes()
    assert attrs["CKA_SENSITIVE"] is True and attrs["CKA_EXTRACTABLE"] is False
    assert attrs["expiry (carried over)"] == "2030-06-01T12:00:00+00:00"
    assert attrs["CKA_END_DATE"] == "2030-05-31"  # rounded down: never later than the expiry


def test_expired_key_rejected_only_by_policy(material):
    der = _generate_with_claims(material, {"expiry": "2026-01-01T00:00:00Z"})
    assert _verify(material, der).valid  # enforcement is left to the CM; opt-in policy here
    with pytest.raises(PolicyError, match="expired"):
        _verify(material, der, reject_expired=True)


def test_ukm_reported_and_rejected_only_by_policy(material):
    ev = profile.build_key_evidence(material.migrated_pkcs8, KEY_ID, material.signer, [material.vendor_int.cert])
    der = artifact.build_artifact(material.migrated_pkcs8, ev, material.recipient_info, ukm=b"context")
    r = _verify(material, der)  # still valid, and decrypts: the ukm feeds the KDF (RFC 9629)
    assert r.decrypted
    assert "ukm present (7 bytes, SHOULD be absent)" in r.checks[0].detail
    assert "ukm       : 7 bytes (SHOULD be absent)" in r.format()
    with pytest.raises(PolicyError, match="ukm"):
        _verify(material, der, reject_ukm=True)
    assert "no ukm" in _verify(material, _generate(material), reject_ukm=True).format()


def test_never_extractable_not_derived(material):
    attrs = _verify(material, _generate(material)).derived_attributes()
    assert "CKA_NEVER_EXTRACTABLE" not in attrs and attrs["CKA_LOCAL"] is False


def test_purpose_policy(material):
    with pytest.raises(PolicyError, match="purposes"):
        _verify(material, _generate(material), allowed_purposes=frozenset({"decrypt"}))


def test_report_on_invalid_message_still_shows_content(material):
    r = profile.examine(_generate(material), [pki.make_ca("Other", "Other").cert])
    assert not r.valid
    text = r.format()
    assert "INVALID (EvidenceError)" in text and KEY_ID in text
