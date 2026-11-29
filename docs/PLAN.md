# PACKeM — Planning Document

**PACKeM** = **P**latform-**A**gnostic **C**ryptographic **Ke**y **M**igration.

This is a living document. Update it as decisions are made so that future
sessions can pick up where the last one stopped. Record decisions in the
"Decision log" with a date; move items out of "Open questions" once settled.

---

## 1. Goal

**Primary deliverable (changed 2026-11-07): a specification of the PACKeM
format.** The spec lives at `docs/packem/packem-spec.md`.

Supporting deliverable: a Python reference implementation (`src/packem/`)
that:

- **generates sample data**: complete, reproducible example sets (PKIs, KEK,
  Evidence(KEK), Migrating Key, PACKeM messages, pretty-prints) used in the
  spec's examples appendix (`packem examples`);
- **verifies and reports** any valid PACKeM message. The verifier is generic:
  it accepts every structure the spec allows, reports everything it finds, and
  applies policy only when asked.

A PACKeM message:

- is encoded with the Cryptographic Message Syntax (CMS, RFC 5652) as an
  AuthEnvelopedData (RFC 5083);
- transfers a **sensitive key** (in this version, a private key), using the PKCS #8 content type from RFC 9939;
- is encrypted for a **KEK of the target CM**. That KEK is itself attested by
  Evidence(KEK);
- carries an **attestation** of the Migrating Key, Evidence(Key) per
  draft-ietf-rats-pkix-key-attestation, as an authenticated attribute. The
  target CM derives the new key's attributes from it.

**Requirement: the attestation MUST remain visible.** It must be readable from
the message without decrypting the key. (User requirement, 2026-11-06,
confirmed by the overview diagram's note.)

The usage context is defined by the user's sequence diagram:
`docs/packem/packem_overview.txt` (PlantUML source) and
`docs/packem/packem_overview.png`. See §5.

## 2. Reference specifications

Local copies are in `docs/specs/` (downloaded 2026-11-06):

| File | Spec | Role in PACKeM |
|---|---|---|
| `rfc5652.txt` | RFC 5652 – CMS | Container: ContentInfo, SignedData, EnvelopedData, attributes |
| `rfc9939.txt` | RFC 9939 – PKCS #8 Private-Key Information Content Types (Feb 2026) | Content type for the transferred key |
| `rfc5083.txt` | RFC 5083 – CMS AuthEnvelopedData | Proposed outer layer: encrypts the key and authenticates the attributes (§4.1) |
| `rfc5084.txt` | RFC 5084 – AES-CCM / AES-GCM in CMS | AEAD algorithms and their parameters for AuthEnvelopedData |
| `rfc5958.txt` | RFC 5958 – Asymmetric Key Packages | `OneAsymmetricKey` (the RFC 9939 content) |
| `rfc9629.txt` | RFC 9629 – KEM algorithms in CMS | `KEMRecipientInfo` (in `OtherRecipientInfo`, `id-ori-kem`) |
| `rfc9935.txt` | RFC 9935 – ML-KEM algorithm identifiers (X.509) | ML-KEM SPKI / private key formats |
| `rfc9936.txt` | RFC 9936 – ML-KEM in CMS | KEMRI profile for ML-KEM: HKDF-SHA256, aes256-wrap for ML-KEM-1024; has examples |
| `rfc9881.txt` | RFC 9881 – ML-DSA algorithm identifiers (X.509) | ML-DSA SPKI / private key formats (seed / expandedKey / both) |
| `draft-ietf-rats-pkix-key-attestation.{html,txt}` | Evidence Encoding for HSMs (editor's copy, 30 Oct 2026) | Attestation format |

Specs that are relevant but not yet downloaded (fetch them when needed):

- RFC 5911 / RFC 5912 – ASN.1 modules for CMS and PKIX (2009 syntax).
- draft-ietf-lamps-pq-composite-kem – composite ML-KEM (future recipient KEMs).
- RFC 3560 – RSA-OAEP in CMS; RFC 5753 – ECC in CMS.
- draft-ietf-lamps-csr-attestation – defines an attribute for carrying Evidence
  (`id-aa-evidence` / EvidenceBundles). We might reuse it for PACKeM.
- RFC 9334 – RATS architecture.

### 2.1 RFC 9939 summary

It only assigns OIDs so that one PKCS #8 structure can be the content of a CMS
message. It says nothing about how that content is protected.

| Name | OID | Content |
|---|---|---|
| `id-ct-privateKeyInfo` | 1.2.840.113549.1.9.16.1.52 | `PrivateKeyInfo` (= `OneAsymmetricKey`, RFC 5958) |
| `id-ct-encrPrivateKeyInfo` | 1.2.840.113549.1.9.16.1.53 | `EncryptedPrivateKeyInfo` (RFC 5958) |

Media type: `application/cms` with ICT `privateKeyInfo` / `encrPrivateKeyInfo`.

### 2.2 Key-attestation draft summary

- `Evidence ::= SEQUENCE { tbs TbsEvidence, signatures SEQUENCE SIZE(1..MAX) OF SignatureBlock, intermediateCertificates [0] SEQUENCE OF Certificate OPTIONAL }`.
  The module uses **EXPLICIT TAGS**.
- `TbsEvidence ::= SEQUENCE { version INTEGER (=1), reportedElements SEQUENCE OF ReportedElement }`.
  Each element has an `elementType` OID and a list of `ReportedClaim { claimType OID, value }`.
- Each signature is over the DER of `TbsEvidence`. `SignerIdentifier` has
  `keyId [0]`, `subjectPublicKeyInfo [1]` and `certificate [2]` (all EXPLICIT,
  at least one present).
- The AK certificate MUST have KU digitalSignature and an EKU containing
  `id-kp-attestationKey`.
- Element types:
  - **transaction**: claims `nonce`, `timestamp`, `ak-spki`.
  - **platform**: claims vendor, hwmodel, FIPS/CC claims, etc.
  - **key**: claims `identifier` (required), `spki`, `extractable`,
    `sensitive`, `never-extractable`, `local`, `device-bound`, `expiry`,
    `purpose`.
- Verifier rules we must implement:
  - reject more than one transaction element or more than one platform element;
  - reject two key elements that describe the same key;
  - reject `device-bound=true` when it contradicts `local`, `extractable` or
    `never-extractable`;
  - each `ak-spki` must match a verified signer;
  - at least one SignatureBlock must verify;
  - all signing certificates must have the same subject DN.
- PEM label: `EVIDENCE`.
- **The OIDs are still TBD.** The draft's examples use placeholders, and we
  should use the same ones until IANA assigns real values:
  - `id-evidence` = `1.3.6.1.5.5.999` (TBDMOD3)
    - element arc `.0.{0,1,2}`, claim arc `.1.{0,1,2}.n`, key-capability arc `.2.n`
  - `id-kp-attestationKey` = `1.3.6.1.5.5.7.3.999` (TBDMOD2)

  Keep every TBD OID in **one module** so it can be swapped easily.
- The draft's examples (Appendix A.1 and A.2) are useful test vectors for our
  Evidence parser.

### 2.3 How the attestation applies to key migration

Draft §2.2, "Key import and HSM clustering", describes the PACKeM scenario. The
destination HSM acts as Verifier and Relying Party. It checks that the key was
held by the source under acceptable conditions (for example FIPS level 3,
non-exportable, dual control) before it imports the key.

Gaps that PACKeM has to fill:

- The draft defines no CMS attribute OID for Evidence.
- The draft defines no binding between the Evidence and the transferred key.
  A natural binding is that the key element's `spki` equals the public key
  derived from the transferred private key.
- Freshness needs a destination-supplied nonce in the transaction element.
- There is tension with the claims themselves. A migratable key cannot be
  `device-bound=true`, and probably has `extractable=true`. We need to decide
  how a "migratable but well-protected" key is expressed. Options: existing
  claims, proprietary claims (draft §5.4), or a PACKeM-specific claim.

## 3. OID allocation

All OIDs live in `src/packem/oids.py`, which is the single source of truth.
Update this table whenever a value is allocated there.

### 3.1 PACKeM OIDs (PKI Consortium CM WG arc, since 2026-11-27)

PACKeM OIDs come from the arc **1.3.6.1.4.1.64279.2.1**, which the PKI
Consortium (IANA PEN **64279**) assigned to its Crypto Module Working Group.
Until 2026-11-27 they came from a fictitious arc under the RFC 5612
documentation PEN 32473 (`1.3.6.1.4.1.32473.1`).

| OID | Name | Purpose |
|---|---|---|
| `1.3.6.1.4.1.64279` | `pkic(64279)` | IANA PEN of the PKI Consortium |
| `…64279.2` | `workgroups(2)` | PKI Consortium working groups |
| `…64279.2.1` | `cryptomodule(1)`; `PKIC_CMWG_ROOT` (oids.py) | Crypto Module WG root, assigned by the PKI Consortium |
| `…64279.2.1.1` | `id-packem` | PACKeM root |
| `…64279.2.1.1.0` | `id-packem-mod` | ASN.1 module arc |
| `…64279.2.1.1.0.1` | `id-mod-packem-2026` | PACKeM ASN.1 module |
| `…64279.2.1.1.1` | `id-packem-ct` | CMS content-type arc (reserved, none allocated yet) |
| `…64279.2.1.1.2` | `id-packem-aa` | Attribute arc |
| `…64279.2.1.1.2.1` | `id-aa-packem-evidence` | Attribute carrying the key-attestation Evidence |
| `…64279.2.1.1.3` | `id-packem-claim` | Arc for migration-specific Evidence claims (reserved, see §2.3) |
| `…64279.2.1.1.4` | `id-packem-alg` | Algorithm identifier arc (reserved) |

### 3.2 Key-attestation draft OIDs (draft placeholders)

These stay the same as the draft's Appendix A examples, so the draft's test
vectors parse unchanged:

- `id-evidence` = `1.3.6.1.5.5.999`
- `id-kp-attestationKey` = `1.3.6.1.5.5.7.3.999`

They are not PACKeM's to allocate. Update them when IANA assigns real values.

## 4. Binding the attestation to the encrypted payload

### 4.1 Layout (decided 2026-11-06)

The user wants the attestation bound to the encrypted payload **without** a
SignedData layer. Proof of origin comes from the AK signature on the Evidence.

- **Plain EnvelopedData cannot do this.** Its only attribute field is
  `unprotectedAttrs` (RFC 5652 §6.1). That field is neither encrypted nor
  integrity-protected, so anyone can strip, swap or add an attribute there
  without detection.
- **AuthEnvelopedData can.** It is **not in RFC 5652**. It is a separate CMS
  content type defined in **RFC 5083 §2.1**, "AuthEnvelopedData Type"
  (`id-ct-authEnvelopedData` = 1.2.840.113549.1.9.16.1.23). Its processing is in
  §2.2 and its ASN.1 module in §4. RFC 5083 updates RFC 3852, the predecessor of
  RFC 5652, and its 2009-syntax module is in RFC 5911. It has `authAttrs [1]`. These are
  DER-encoded, and the encoding (re-tagged as SET OF) is fed to the AEAD cipher
  (for example AES-GCM, RFC 5084) as AAD. The `mac` field is the AEAD tag. If
  the attributes, the ciphertext or the encrypted-content type change, the tag
  check fails. RFC 5083 also says `authAttrs` MUST be present when the inner
  content type is not `id-data`, which is the case for `id-ct-privateKeyInfo`.
  `unauthAttrs [2]` is still available for unbound data.

```
ContentInfo { contentType: id-ct-authEnvelopedData (1.2.840.113549.1.9.16.1.23)
  AuthEnvelopedData {
    version 0
    recipientInfos        -- destination HSM (KTRI / KARI / KEMRI ...)
    authEncryptedContentInfo {
      contentType: id-ct-privateKeyInfo (RFC 9939)
      contentEncryptionAlgorithm: aes256-GCM (RFC 5084)
      encryptedContent: AEAD(OneAsymmetricKey)
    }
    authAttrs {                         -- AAD, bound by the AEAD tag
      content-type: id-ct-privateKeyInfo
      id-aa-packem-evidence: Evidence   -- AK-signed attestation
    }
    mac: GCM tag
  } }
```

### 4.2 What each mechanism guarantees

There is a subtlety. The AEAD tag is keyed with the CEK, and the CEK is chosen
by the sender. With KTRI and KEMRI, anyone who has the recipient's public key
can produce a valid AuthEnvelopedData. So `authAttrs` proves that "whoever
created this ciphertext put this Evidence with it", but it does **not** prove
origin. The full binding needs three checks together:

1. **AEAD tag (authAttrs):** an intermediary cannot strip or replace the
   Evidence on an existing artifact, because it doesn't know the CEK.
2. **Evidence signature (AK chain + `id-kp-attestationKey`):** this proves
   origin and the key's properties.
3. **Key binding:** after decryption, the public key derived from
   `OneAsymmetricKey` MUST equal the Evidence key element's `spki` claim. Without
   this check, an attacker could pair a replayed, genuine Evidence with a key of
   their own choosing, encrypted to the recipient. Only the holder of the
   attested private key can pass it.
4. **Freshness:** the Evidence transaction `nonce` must equal the nonce the
   destination supplied. This stops replay of an old artifact.

Recipient binding, i.e. a claim carrying a hash of the recipient's public key,
was considered and **rejected** (2026-11-06): no need to bind the recipient.
Freshness and destination intent rely on the nonce.

### 4.3 Alternatives considered

- **SignedData( EnvelopedData )**: works, but the signature duplicates the AK's
  proof of origin. Rejected by the user as unnecessary.
- **Evidence inside `OneAsymmetricKey.attributes`**: bound and confidential
  (with AEAD), but nobody can inspect it before decrypting. **Rejected**: the
  attestation must stay visible (see the requirement in §1).
- **AuthenticatedData (RFC 5652 §9)**: MACs its attributes but doesn't
  encrypt the content, so it is not suitable on its own.

### 4.4 PoC algorithm profile (decided 2026-11-06)

| Item | PoC choice | Spec | OID |
|---|---|---|---|
| Outer content type | AuthEnvelopedData | RFC 5083 | 1.2.840.113549.1.9.16.1.23 |
| Inner content type | `id-ct-privateKeyInfo` | RFC 9939 | 1.2.840.113549.1.9.16.1.52 |
| Content encryption | AES-256-GCM, 12-byte nonce, 16-byte ICV | RFC 5084 | 2.16.840.1.101.3.4.1.46 |
| Recipient | `OtherRecipientInfo` / `KEMRecipientInfo` | RFC 9629 | `id-ori-kem` 1.2.840.113549.1.9.16.13.3 |
| KEM (wrapping key) | **ML-KEM-1024** | RFC 9935 / 9936 | 2.16.840.1.101.3.4.4.3 |
| KDF | HKDF-SHA512 (2026-11-13; was HKDF-SHA256) | RFC 8619; RFC 9936 MUST-supports SHA-256, MAY others | 1.2.840.113549.1.9.16.3.30 |
| Key wrap | AES-256 key wrap, `kekLength` 32 (RFC 9936 MUST for ML-KEM-1024) | RFC 3565 | 2.16.840.1.101.3.4.1.45 |
| Migrating Key | **ML-DSA-44** (`OneAsymmetricKey`, seed format) | RFC 9881 | 2.16.840.1.101.3.4.3.17 |
| AK / Evidence signature | **ML-DSA-87** (pure, empty context) | RFC 9881 / FIPS 204 | 2.16.840.1.101.3.4.3.19 |

Design rules that follow:

- **KEM agility.** Future versions will allow **composite KEMs**
  (draft-ietf-lamps-pq-composite-kem). The recipient code must therefore be
  written against a generic KEM interface: `encapsulate(pub) -> (ss, ct)` and
  `decapsulate(priv, ct) -> ss`, selected by the `kem` AlgorithmIdentifier.
  Nothing outside the KEM registry should assume ML-KEM. KEMRecipientInfo
  already carries the KEM OID, so composite KEMs slot in without changing the
  artifact structure.
- **Key agility.** The Migrating Key can be **any private key**. The artifact
  and verifier must handle `OneAsymmetricKey` generically: get the public key
  from the private key through a per-algorithm registry, and compare its SPKI
  DER with the Evidence `spki` claim. ML-DSA-44 is only the PoC instance.

### 4.5 Evidence(Key) content (decided 2026-11-06)

Claims the user asked for:

| Element | Claim | Type | Notes |
|---|---|---|---|
| platform | `hwserial` | UTF8String | platform serial number |
| platform | `fipsboot` | BOOLEAN | FIPS claims |
| platform | `fipsver` | UTF8String | e.g. "FIPS 140-3" |
| platform | `fipslevel` | INTEGER | |
| platform | `fipsmodule` | UTF8String | |
| key | `spki` | SubjectPublicKeyInfo | SPKI of the Migrating Key. This is the **binding** to the payload (§4.2) |
| key | `purpose` | KeyPurposes | exactly one purpose: **`sign`** (`id-evidence-key-capability-sign`) |

Claims the draft makes mandatory, so they are added as well:

| Element | Claim | Why |
|---|---|---|
| key | `identifier` | Draft §5.2: a key element MUST report `identifier`. |
| transaction | `ak-spki` | Draft §6.2: the Attesting Environment MUST add one per signing AK. |
| transaction | `nonce` | **OPTIONAL** (2026-11-07). Since 2026-11-24 the diagram has Nonce_Key (Importing Operator → Source CM); included only when supplied. Evidence(KEK) likewise carries Nonce_KEK (Exporting Operator → Target CM). |

Optional: transaction `timestamp`.

## 5. Roles and message flow (from `docs/packem/packem_overview.txt`, 2026-11-07)

Roles:

- **ExportingOperator**: operates the SourceCM.
- **SourceCM**: holds the key to migrate and is the Attester for Evidence(Key).
- **TargetCM**: receives the key, and is the Attester for Evidence(KEK).
- **ImportingOperator**: operates the TargetCM.

Flow (nonces added 2026-11-24; they are optional):

1. ExportingOperator → ImportingOperator: Nonce_KEK.
2. ImportingOperator → TargetCM: create a KEK for "import". The TargetCM
   returns `UUID_KEK`.
3. ImportingOperator → TargetCM: request Evidence(UUID_KEK, Nonce_KEK). The
   TargetCM returns **Evidence(KEK)**.
4. ImportingOperator → ExportingOperator: Evidence(KEK), Nonce_Key.
5. ExportingOperator verifies Evidence(KEK).
6. ExportingOperator → SourceCM:
   `GeneratePACKeM(UUID_KeyS, Evidence(KEK), Nonce_Key)`. The SourceCM then:
   - generates Evidence(Key), with Nonce_Key;
   - formats the key as PKCS #8;
   - encrypts the key for the KEK, with Evidence(Key) attached;
   - returns **PACKeM(Key, Evidence(Key))**.
7. ExportingOperator → ImportingOperator: the PACKeM message. *The
   ImportingOperator can inspect Evidence(Key) without decrypting.*
8. ImportingOperator → TargetCM: `IngestPACKeM(UUID_KEK, PACKeM)`. The
   TargetCM then:
   - decrypts with the KEK;
   - **derives the key attributes from Evidence(Key)**;
   - creates the key;
   - returns `UUID_KeyT`.

Consequences for the design:

- **The recipient key is attested by Evidence(KEK), not a certificate.** The
  SourceCM takes the KEK's SPKI from the key element of Evidence(KEK). The
  KEMRecipientInfo `rid` is the `subjectKeyIdentifier` derived from that SPKI
  (RFC 5280 §4.2.1.2 method 1, the same convention as the draft's keyId
  examples). The TargetCM also learns `UUID_KEK` out of band in `IngestPACKeM`.
- **Evidence(KEK) contents** (spec section "Evidence Exchanged by the Parties"):
  - one key element (`identifier` = UUID_KEK, `spki` of the KEM key, `purpose`
    exactly `decapsulate` for a KEM, `unwrap` otherwise);
  - `device-bound=true` and `sensitive=true` SHOULD be reported;
    `extractable`, if present, MUST be false;
  - a platform element SHOULD be present;
  - signed by the TargetCM's AK.
- **Nonces are optional** (2026-11-24 diagram). Nonce_KEK comes from the
  ExportingOperator (the verifier of Evidence(KEK)) and Nonce_Key from the
  ImportingOperator (the verifier of Evidence(Key)). Spec section
  "Use of Nonces in Exchanged Evidence" (#evidence-nonce).
- **Key identifiers are per-CM** (2026-11-07; renamed 2026-11-10). Each CM
  assigns its own unique identifier. UUID_KeyS (source) appears in
  Evidence(Key) as `identifier`; the TargetCM assigns a new UUID_KeyT at
  ingestion. Several ingestions produce several copies with different
  UUID_KeyT values. The KEK identifier is UUID_KEK.
- **The verifier is generic.** It reports all claims and the attributes the
  TargetCM would derive (for example `purpose: sign` → `CKA_SIGN=true`).
  Nonce, FIPS, purpose and algorithm restrictions are policy options, not
  format rules.

## 6. Open questions (need user decision)

1. ~~Implementation language~~: **decided, Python** (see the decision log).
2. ~~CMS layering~~: **decided.** AuthEnvelopedData (RFC 5083) with no
   SignedData (§4.1). For the record, the earlier options were:
   - (a) EnvelopedData or AuthEnvelopedData only;
   - (b) SignedData( EnvelopedData( key ) ): the outer signature can be checked
     without decrypting;
   - (c) EnvelopedData( SignedData( key ) ): sign-then-encrypt, so the
     attestation is hidden from intermediaries.
3. ~~Where the Evidence attribute goes~~: **decided.** In AuthEnvelopedData
   `authAttrs` (§4.1). For the record, the earlier options were:
   - a SignerInfo signed attribute;
   - the RFC 5958 `OneAsymmetricKey.attributes` (stays with the key, and is
     confidential when enveloped);
   - EnvelopedData `unprotectedAttrs` (Evidence is already signed by the AK).
4. ~~Attribute OID~~: **decided.** PACKeM defines its own OIDs, now under
   the PKI Consortium CM WG arc (§3.1). The Evidence attribute is `id-aa-packem-evidence`.
   ~~Attribute value~~: **decided.** The value is the bare `Evidence` structure.
5. ~~Recipient mechanisms~~: **decided.** ML-KEM-1024 through KEMRecipientInfo
   for the PoC. Composite KEMs come later (§4.4).
6. ~~Key types to migrate~~: **decided.** Any private key in general.
   ML-DSA-44 for the PoC (§4.4).
7. ~~Who signs the outer CMS~~: not applicable, since there is no SignedData layer.
   ~~AK algorithm~~: **decided, ML-DSA-87.**
8. **Expressing a migratable key** in Evidence claims (see §2.3). New claims would go under `id-packem-claim` (§3.1).
9. Is there an existing PACKeM write-up, for example from Crypto4A or the IETF,
   that this project should follow?
10. ~~Freshness / replay~~: **decided (2026-11-07).** Whether to use a nonce,
    and how to distribute it between the Exporting and Importing Operators, is
    a **policy decision between the two parties**. The nonce is OPTIONAL in
    Evidence(Key) (Nonce_Key) and in Evidence(KEK) (Nonce_KEK, 2026-11-24). If one is agreed, the SourceCM MUST include it unchanged,
    and a verifier expecting it MUST check it. The Security Considerations state
    that **nothing prevents an Importing Operator from reusing a KEK for
    multiple transactions**, and list the consequences.
11. ~~Spec format~~: **decided (2026-11-07).** kramdown-rfc Markdown, docname
    `draft-jpfiset-packem-latest`. The toolchain (`kramdown-rfc`, `xml2rfc`) is
    not installed yet.
12. **Evidence(KEK) contents** (partly decided 2026-11-07): the KEK purpose is
    exactly one of `decapsulate` (KEM) or `unwrap` (key wrapping / transport),
    by algorithm; no other purpose. `extractable` is not required (covered by
    `device-bound`, SHOULD be true). Evidence(KEK) SHOULD include a platform
    element (user); the deciding information is policy, out of scope. Still
    open: whether `device-bound=true` becomes a MUST.

## 7. Project shape (updated 2026-11-07)

Deliverables:

```
docs/packem/packem-spec.md        THE SPECIFICATION (kramdown-rfc Markdown, I-D structure)
docs/packem/packem_overview.*     user's sequence diagram (PlantUML source + PNG). The spec's
                                  ASCII figure is derived from it.
docs/packem/examples/             sample data generated by `packem examples`; embedded in the
                                  spec's Examples appendix
```

Reference implementation:

```
src/packem/
  oids.py       every OID; names use RFC spellings (_SPEC_NAMES)
  asn1.py       asn1crypto schemas (generic SPKI, Evidence, AuthEnvelopedData, KEMRI, ...)
  errors.py     FormatError / EvidenceError / DecryptionError / BindingError / PolicyError
  keys.py       PEM/DER, SPKI, RFC 5280 key ids, sign/verify registry
  pki.py        own path validator + AK cert checks; demo CA/AK/KEM cert builders (optional key=)
  evidence.py   claim registry; build/sign, parse, verify (draft §5, §6.4); pretty-print
  kem.py        KEM registry (ML-KEM-768/1024), HKDF, AES-KW, AES-GCM
  artifact.py   AuthEnvelopedData build/inspect/open; check_packem_framing = spec format rules;
                AlgorithmProfile, MINIMAL_PACKEM_PROFILE, ALGORITHM_PROFILES = spec "Algorithm Profiles"
  profile.py    diagram roles: build_kek_evidence (TargetCM), verify_kek_evidence (Exporter),
                generate (SourceCM), examine/verify -> Report (Importer / TargetCM)
  examples.py   seeded example set (stable keys) + check_spec() for the spec's {::include} lines
  cli.py        examples | kek-evidence | verify-kek | generate | verify | dump | nonce
tests/          80 tests: draft + RFC 9936 vectors, Evidence rules, binding attacks, format
                and Evidence requirements, policy, CLI flows, spec includes
```

Regenerate the examples (the spec includes them with `{::include examples/NAME}`, so it does
not change; `--spec` checks that every included file exists):

```
.venv/bin/packem examples docs/packem/examples --spec docs/packem/packem-spec.md
```

Verifier semantics:
- `examine()` never raises. It returns a `Report` with every check, the error
  (if any), the full content and the attributes the TargetCM would derive.
- `verify()` raises on an invalid message.
- Format rules (spec MUSTs) are always enforced.
- `Policy` (nonce, FIPS, purposes, ML-DSA-87-only) is applied only when given.
- Without the KEK, the verdict is "valid as far as checkable without the KEK".

### 7.1 Writing rules for the spec

- **No "whose" for non-human entities** (user, 2026-11-27). Do not use "whose"
  when it refers to a key, a module, a message, an algorithm or any other
  non-human entity: rephrase with "with", "that has", "of which" or a new
  sentence (for example "a key with an expiry that has passed", not "a key
  whose expiry has passed"). "Whose" is acceptable only for people; the
  operators (Exporting Operator, Importing Operator) can be assumed to be
  humans. Applies to the spec and to user-visible text of the reference
  implementation (CLI help, report text). Older decision-log entries quote
  earlier wording and are left as history.
- **"Their" for a person of unknown gender** (user, 2026-11-28). Refer to a human of unknown gender with
  "their" / "they" (for example "a key of their choosing" for anyone who controls a CM). Use "its" only for
  non-human entities (keys, CMs, messages). See also the "whose" rule above.
- **Canadian spelling** (user, 2026-11-29). The author is Canadian. Spelling that mixes British and American
  forms (for example "favour", "Acknowledgements") follows Canadian usage: keep it, and do not propose
  spelling harmonization.
- **aasvg dash minimums for the PDF output** (user, 2026-11-27). In `~~~ aasvg` figures:
  - an arrowhead needs at least two dashes next to it: `-->` and `<--` render, `->` and `<-` do not;
  - a line without an arrowhead needs at least three dashes: `---` renders, `--` does not.
  So a labelled arrow is at least `--- label -->`. When a label does not fit, widen the column rather than
  shorten a dash run (Figure 1's Target CM–Importing Operator column is 21 characters for `--- Evidence(KEK) -->`).
  Generate or check figures by script: every dash run next to `<` or `>` has >= 2 dashes, every other run >= 3.

## 8. Environment notes

- **Commits are made by the user, manually** (user, 2026-11-27). Never commit, and never offer to
  commit or push on the user's behalf. Leave changes in the working tree; check `git status` /
  `git log` when the commit state matters instead of asking the user.
- The Bash sandbox (bubblewrap) fails to start in this directory with
  `Can't create file at .../packem/.claude/settings.json: Read-only file system`.
  Commands have been run with the sandbox disabled. On 2026-11-24 it failed
  differently: `apply-seccomp: write /proc/self/setgroups (nested userns is
  capability-restricted ...)`, so no shell command could run in the sandbox.
- OpenSSL 3.5.5 is available. Interop findings:
  - **OpenSSL bug:** it decodes AuthEnvelopedData `authAttrs` as
    `[2] IMPLICIT SET OF X509_ALGOR`, but RFC 5083 §2.1 says
    `[1] IMPLICIT AuthAttributes`. OpenSSL therefore **cannot parse any PACKeM
    artifact** (`wrong tag ... Field=mac`). Verified by re-tagging a test
    artifact to `[2]`, which OpenSSL then accepts. Our encoding follows the RFC.
  - The OpenSSL 3.5.5 CMS code does not support ML-KEM recipients
    (`openssl cms -encrypt` to an ML-KEM certificate fails with "operation not
    supported for this keytype").
  - `openssl pkeyutl -decap` works for ML-KEM-512, so the tests use it to
    decapsulate the RFC 9936 example. `cryptography` 50 has no ML-KEM-512.
  - Independent interop evidence therefore comes from the RFC 9936 Appendix C
    vector (KEMRI, HKDF, AES-KW, AES-GCM) and the draft's Appendix A vectors
    (Evidence verification to the draft's RootCA).
- `asn1crypto` pitfalls (all handled in `asn1.py`):
  - EXPLICIT tagging on a `core.Any` field is **silently dropped** on encode.
    Use concrete classes, for example `x509.Certificate`, for explicitly tagged
    fields.
  - `dump()` on a tagged child includes its tag. Use `.untag().dump()`
    (`asn1.inner_der`). For `authAttrs [1]` this gives exactly the RFC 5083 AAD.
  - Never test OPTIONAL presence with `.native`: it parses recursively and
    fails on opaque or PQC content. Use `asn1.present()`, which checks
    `core.Void`.
  - Never `dump(force=True)` structures that contain PQC certificates.
  - SET OF children are DER-sorted on encode.
- `asn1crypto` 1.5.1 does **not** know the PQC algorithms. `keys.PublicKeyInfo`
  and `keys.PrivateKeyInfo` raise `KeyError` on ML-KEM and ML-DSA OIDs. Treat
  SPKI and `OneAsymmetricKey` as opaque DER (or use our own generic schema) and
  let `cryptography` do all key handling. Also, `asn1crypto.cms` predates
  RFC 9629, so KEMRecipientInfo needs our own schema.
- `cryptography` 50: in `mlkem`, `encapsulate()` returns `(shared_secret,
  ciphertext)`. ML-DSA-44 PKCS #8 output uses the 32-byte seed format. There
  is no ML-KEM-512. ML-DSA certificates can be signed and checked with
  `verify_directly_issued_by`, but the built-in `x509.verification` only
  supports Web PKI profiles, so `pki.validate_path` is our own.
- Python environment: a project-local venv at `.venv/` (git-ignored), created
  with `python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"`. It has
  cryptography 50.0.2, asn1crypto 1.5.1 and pytest 9.2.0. Run the tests with
  `.venv/bin/python -m pytest`.
- Keep all work for this effort inside `packem/`. Don't use the parent repo for
  conventions.

## 9. Decision log

| Date | Decision |
|---|---|
| 2026-11-06 | Project lives in `jp_work/packem`, self-contained. Specs saved under `docs/specs/`. |
| 2026-11-06 | Use the draft's placeholder OIDs (`1.3.6.1.5.5.999`, `id-kp 999`) for the attestation draft's own OIDs until IANA assignment. |
| 2026-11-06 | **Language: Python** (≥3.12; developed on 3.14). Libraries: `cryptography`, `asn1crypto`; tests with `pytest`. |
| 2026-11-06 | **No SignedData layer.** Proof of origin comes from the AK-signed Evidence. The Evidence must be bound to the encrypted payload. |
| 2026-11-06 | **The attestation must remain visible** (readable without decrypting). This rules out carrying it inside the encrypted `OneAsymmetricKey`. |
| 2026-11-06 | **Artifact = AuthEnvelopedData (RFC 5083)**, inner content `id-ct-privateKeyInfo` (RFC 9939), AEAD content encryption (AES-GCM, RFC 5084). The **Evidence goes in `authAttrs`** as `id-aa-packem-evidence`, next to the content-type attribute. The verifier must check the AEAD tag, the Evidence signatures and AK chain, that the decrypted key's public key equals the key-element `spki`, and the nonce (§4.2). |
| 2026-11-06 | **Wrapping KEM: ML-KEM-1024** through KEMRecipientInfo (RFC 9629/9936: HKDF-SHA256 and aes256-wrap). Composite KEMs later, so keep the KEM code pluggable. |
| 2026-11-06 | **Migrated key: any private key**; ML-DSA-44 for the PoC. |
| 2026-11-06 | **Evidence claims:** platform `hwserial` and the FIPS claims (`fipsboot`, `fipsver`, `fipslevel`, `fipsmodule`); key `spki` and `purpose`. The draft-mandated `identifier`, `ak-spki` and `nonce` are added too (§4.5). |
| 2026-11-06 | **AK = ML-DSA-87.** The migrated key's `purpose` is exactly `[sign]`. The `id-aa-packem-evidence` attribute value is the **bare `Evidence`**. **No recipient-binding claim.** |
| 2026-11-06 | Verifier default: only ML-DSA-87 is accepted for Evidence signatures (`Policy.accepted_signature_algorithms`). The Evidence is verified before decryption. PEM label for artifacts is `CMS` (RFC 7468). |
| 2026-11-07 | **Project goal changed: write the PACKeM format specification** (`docs/packem/packem-spec.md`). The code becomes a reference implementation: it generates sample data for the spec's examples and verifies and reports any valid PACKeM message. |
| 2026-11-07 | The usage context is the user's sequence diagram (`docs/packem/packem_overview.*`). The recipient is a TargetHSM KEK attested by **Evidence(KEK)**. `rid` = subjectKeyIdentifier derived from the KEK SPKI. The Evidence(Key) **nonce becomes optional** (freshness is an open question, §6.10). |
| 2026-11-07 | Spec written as **kramdown-rfc Markdown** (`docs/packem/packem-spec.md`, docname `draft-jpfiset-packem-latest`). Examples are generated and embedded with `packem examples --spec`. |
| 2026-11-07 | **Docname confirmed by the user: `draft-jpfiset-packem-latest`.** |
| 2026-11-07 | **Spec format confirmed by the user: kramdown-rfc Markdown.** |
| 2026-11-07 | **Nonce distribution is a policy decision between the Exporting and Importing Operators** (out of scope). The spec's Security Considerations (§ Freshness and Replay) must say that nothing prevents KEK reuse across transactions. |
| 2026-11-07 | Security Considerations, per the user: **the PACKeM message MUST be assumed public. As long as the KEK exists, the migrated key can be recovered.** "Target HSMs SHOULD destroy or retire an import KEK after use" is restored as a recommendation, but the mechanism is **out of scope** of the spec. |
| 2026-11-07 | **UUID_Key is assigned independently by each HSM and is unique within it** (user). The source UUID_Key (the Evidence(Key) `identifier` claim) differs from the target UUID_Key assigned at ingestion. The TargetHSM MUST NOT use the claim as the new key's identifier (provenance only). Repeated `IngestPACKeM` with the same KEK and message creates multiple copies, each with its own target UUID_Key. |
| 2026-11-07 | Proposed in the spec, pending user review: Evidence(KEK) MUST report `extractable=false` and purpose `decapsulate`. Evidence(Key) MUST have exactly one key element (identifier, spki, purpose) and MUST NOT be `device-bound=true`. Exactly one KEMRecipientInfo with `rid` = SKI. The algorithm profile is strict (ML-KEM-1024 / HKDF-SHA256 / AES-256-KW / AES-256-GCM). Verifiers MUST support ML-DSA-87 and MAY accept others. The TargetHSM maps purposes to PKCS#11 CKA_* attributes (CKA_LOCAL and CKA_NEVER_EXTRACTABLE false). |
| 2026-11-07 | Security Considerations (Attestation of the KEK), per the user: **the Exporting Operator SHOULD ensure Evidence(KEK) reports the KEK bound to the Target HSM (`device-bound=true`)**. Otherwise the KEK could be moved to other platforms and the migrated key could escape the destination platform. Implemented: the example Evidence(KEK) reports `device-bound=true` (default of `build_kek_evidence`); the spec's Evidence(KEK) section says `device-bound` SHOULD be true; `verify_kek_evidence(require_device_bound=True)` / CLI `--require-device-bound` (verify-kek, generate) raises PolicyError otherwise; verify-kek reports the claim and generate warns when it is not true. |
| 2026-11-07 | **Evidence(KEK) purpose and extractable** (user): the KEK MUST have exactly one purpose, `decapsulate` or `unwrap` depending on its algorithm (KEM -> decapsulate); no other purpose is acceptable. Evidence(KEK) need not report `extractable`, since `device-bound` covers it. Spec and verifier: `extractable`, if present, MUST be false (confirmed by the user). `profile.kek_purpose()`; `verify_kek_evidence` checks purposes == [expected]; the example Evidence(KEK) has only sensitive + device-bound. This supersedes the proposed "Evidence(KEK) MUST report extractable=false and purpose decapsulate". |
| 2026-11-07 | **Evidence(KEK) SHOULD include a platform element** (user): the Exporting Operator must ensure the destination platform/HSM is the correct one; the information it needs for that decision is policy and out of scope. Spec: Evidence(KEK) section, verification step 3, and a Security Considerations paragraph (a valid Evidence(KEK) from another genuine HSM of the same vendor could redirect the key). Verifier: `KekInfo.platform`, `verify_kek_evidence(require_platform=True)` / CLI `--require-platform` (PolicyError); verify-kek prints the platform claims and warns when absent; generate warns. |
| 2026-11-10 | **Identifier names follow the updated diagram** (user): `Kek_UUID` → `UUID_Kek` (renamed `UUID_KEK` on 2026-11-25); the migrated key's identifier is `UUID_KeyS` on the SourceHSM and `UUID_KeyT` on the TargetHSM (previously "source/target UUID_Key"). Spec terminology, figure, flow, Evidence section, ingestion, derivation and Security Considerations updated; verifier report and CLI help use the new names. |
| 2026-11-10 | **Spec section 5 renamed "Evidence Exchanged by the Parties"** (anchor `#evidence`, user): the Evidence(Key) and Evidence(KEK) sections are not profiles. "Profile" is kept only for the algorithm profile (user: "algorithm profile is fine"). The verifier step "Evidence(Key) PACKeM profile" is now "Evidence(Key) requirements"; KEM/algorithm errors say "PACKeM algorithm profile". Subsections reordered chronologically: 5.1 Evidence(KEK), 5.2 Evidence(Key) (user). |
| 2026-11-10 | **The `identifier` claim (UUID_KeyS) is optional in Evidence(Key)** (user chose "truly optional"). This departs from draft-ietf-rats-pkix-key-attestation §5.2 (every key element MUST report an identifier); the spec has an editor's note, and verifiers of Evidence(Key) MUST accept a key element without it. Code: `evidence.check_structure` / `verify_evidence(require_key_identifier=False)` used by `profile.examine`; `generate(key_identifier=None)` and CLI `--key-id` optional; the report shows "not reported". Evidence(KEK) and generic Evidence still require the identifier. The examples still carry UUID_KeyS. |
| 2026-11-10 | **Review edits integrated** (user, and Jim Goodman's review commit 88c6a74). The Evidence(Key) `identifier` bullet no longer names UUID_KeyS or repetition. Visibility of Evidence(Key): parties may use PACKeM with a confidential channel or other protection. Fix-ups: author YAML indentation restored (it no longer parsed), "MUST not" → "MUST NOT", long lines rewrapped. |
| 2026-11-10 | **"Claims about compliance"** (user): term defined in the spec's Terminology for the draft's FIPS 140 (`fipsboot`, `fipsver`, `fipslevel`, `fipsmodule`) and Common Criteria (`ccmoduleid`, `ccboot`, `ccscheme`, `ccrequirement`, `cceallevel`) platform claims; they report the mode of operation, not the certification status. Used in the Introduction, Evidence(Key) platform element, Evidence(KEK) verification policy and inspection policy. The verifier's `Policy` still only checks FIPS (`min_fips_level`, `require_fips_boot`). |
| 2026-11-10 | **Common Criteria policy options in the verifier** (user). `Policy.require_cc_boot`, `accepted_cc_schemes`, `accepted_cc_requirements`, `min_cc_eal_level`; CLI `verify --require-cc-boot --cc-scheme --cc-requirement --min-cc-eal N`. Any scheme/requirement/EAL criterion implies `ccboot=true`, and `--min-fips-level` now implies `fipsboot=true` (the draft says those claims have no meaning otherwise). `profile.parse_eal()` follows the draft's EAL EBNF. FIPS and CC criteria are cumulative (AND). The example platforms (and tests) now also report CC claims (CCRA:2022, EN 419 221-5:2018, EAL4+ALC_FLR.2,AVA_VAN.5). Not done: policy on augmentation SARs, and compliance policy in `verify-kek`. |
| 2026-11-13 | **Key identifier claim, revised** (user; supersedes the 2026-11-10 "truly optional" entry). The sample code always generates an `identifier` (respecting the Evidence draft §5.2): `generate`/`build_key_evidence`/`build_kek_evidence` reject an empty identifier, CLI `--key-id` is required again. The PACKeM verifier ignores a missing identifier in both Evidence(Key) and Evidence(KEK) (`require_key_identifier=False`); the report prints "not reported". The spec places no requirement on `identifier`: a paragraph at the start of "Evidence Exchanged by the Parties" says the draft requires it, PACKeM does not depend on it, and a PACKeM verifier does not reject Evidence lacking it; the editor's note about departing from the draft was removed. |
| 2026-11-13 | **Spec samples included with kramdown-rfc `{::include examples/NAME}`** (user), replacing the BEGIN/END-EXAMPLE regions filled by `fill_spec()`. Regenerating samples no longer modifies the spec. `examples --spec` now runs `check_spec()`, which only checks that every included file exists. Paths are relative to `docs/packem/`: render from there. Untested with kramdown-rfc (not installed). The four samples with lines over 72 characters (kek-evidence.txt, packem.txt, both reports) use `{::include-fold ...}` (RFC 8792 folding, user). |
| 2026-11-13 | **"Algorithm Requirements" became "Algorithm Profiles"** (user), so more than one profile can be defined. The first is the **Minimal PACKeM Profile** (ML-KEM-1024, HKDF-SHA256, kekLength 32, AES-256 key wrap, AES-256-GCM with 12-octet nonce / 16-octet ICV / 32-octet CEK, ML-DSA-87 Evidence signature), which implementations MUST support. A message uses exactly one profile, identified by its algorithm identifiers (no profile field); which profiles the parties use is policy. The rest of the spec refers to "the algorithm profile" (Content Encryption, Recipient Information, Evidence(KEK) spki, Evidence signatures, Generation, Ingestion, AAD, Security Considerations); the composite-KEM editor's note moved to the profile. Code: `artifact.AlgorithmProfile`, `MINIMAL_PACKEM_PROFILE`, `ALGORITHM_PROFILES`, `match_algorithm_profile()`; `check_packem_framing` returns the profile, the report's structure check names it. Section title written "Algorithm Profiles" (user wrote "Algorithms Profiles"). |
| 2026-11-13 | **Minimal PACKeM Profile KDF changed to HKDF-SHA512** (user; `id-alg-hkdf-with-sha512`, 1.2.840.113549.1.9.16.3.30), matching the strength of ML-KEM-1024 / ML-DSA-87. RFC 9936 only mandates HKDF-SHA256 (MAY others), so an RFC 9936-minimal CMS implementation cannot process such messages; the spec says so. Code: `MINIMAL_PACKEM_PROFILE.kdf`, `build_artifact(kdf=, wrap=)` takes the profile's values; the RFC 9936 test vector (HKDF-SHA256) still decrypts since decryption follows the message's `kdf`. |
| 2026-11-13 | **Threat review (docs/pkic_cm/threats.txt), suggestions 1 and 2 applied** (user). (1) Threat 1.2: Inspection step 4 "Expected source": the Importing Operator SHOULD compare `spki` and Source HSM platform claims (e.g. `hwserial`) with the values agreed with the Exporting Operator; new Security Considerations "Substitution of the PACKeM Message" (anyone with the KEK public key and a genuine HSM of an accepted vendor can build a valid message). Verifier: `Policy.expected_key_spki`, `expected_platform`; CLI `--expect-key`, `--expect-platform NAME=VALUE`. (2) Threat 2.2: "Algorithm Profiles" defines a profile's security strength (lowest of KEM/KDF/wrap/content encryption, SP 800-57 bits; ML-KEM/ML-DSA categories 1/3/5 = 128/192/256) — Source HSM MUST NOT produce, verifier MUST reject, a message whose profile is weaker than the Migrated Key; unknown key strength SHOULD be reported. Minimal profile = 256 bits. Code: `keys.security_strength()`, `AlgorithmProfile.security_strength`, `artifact.check_security_strength()`, new report step "security strength", `generate` refuses. Remaining review suggestions 3–6 not applied. |
| 2026-11-13 | **Threat review suggestion 4 applied (threat 2.1, Quorum)** (user). Ingestion: "A Target HSM MUST apply its own import policy before step 3 (authorization or quorum), also for KEK creation; out of scope" — mirrors the export-side sentence in Generation; like it, it is HSM behaviour that a message verifier cannot enforce. New Security Considerations "Authorization and Quorum" (#authorization): no authorization in the message; a single operator could create a KEK on a genuine but faulty HSM and exploit the key, or ingest repeatedly; deployments SHOULD require a quorum (M of N) for export, KEK creation and ingestion. No code change. |
| 2026-11-13 | **Terminology vs. the CM WG threat model** (user): `docs/pkic_cm/threats.txt` predates the spec. "PACKeM message" replaces "key migration artifact", and "HSM" replaces "Cryptographic Module"/"CM". The spec keeps its own terms; no mapping is added to its Terminology. |
| 2026-11-13 | **Threat review suggestions 5 and 6 applied** (user). (5) Algorithm Choices: forging Evidence(KEK) via a weaker accepted signature algorithm lets an attacker substitute its KEK and decrypt the Migrated Key; an Exporting Operator SHOULD accept for Evidence(KEK) only signature algorithms at least as strong as the Migrated Key (not enforced by the verifier; `verify_kek_evidence(accepted_signature_algorithms=)` exists). (6) "Visibility of Evidence(Key)" became "Visibility of Evidence" (#visibility) and covers what Evidence(KEK) discloses. `docs/pkic_cm/threats.txt` rewritten in the spec's terms (PACKeM message, HSM, Source/Target HSM, Importing Operator, Migrated Key, ingest). Only suggestion 3 remains. |
| 2026-11-13 | **Threat review suggestion 3 applied (threat 3.2, Semantics)** (user). Derivation of Key Attributes: protection MUST NOT be less restrictive than reported (`sensitive` true → CKA_SENSITIVE true; `extractable` false → CKA_EXTRACTABLE false); less restrictive values SHOULD be carried over; stricter MAY. `expiry` MUST be carried over and never extended; coarser attributes such as CKA_END_DATE are rounded down; a Target HSM SHOULD NOT ingest an expired key. Verifier: `Policy.reject_expired` (default true; CLI `--allow-expired`), derived attributes show "expiry (enforced)" and CKA_END_DATE (expiry date − 1 day). The example Evidence(Key) now reports `sensitive=true` and an expiry 3 years ahead; `key_claims` JSON accepts ISO 8601 expiry. The "migratable only under conditions" editor's note stays open (PLAN §6.8). All six review suggestions are now applied. |
| 2026-11-24 | **Nonces in both Evidence, user edit (commit c432455) integrated.** Diagram: ExportingOperator → ImportingOperator Nonce_KEK (in Evidence(KEK)); ImportingOperator → ExportingOperator Nonce_Key with Evidence(KEK), passed to GeneratePACKeM (in Evidence(Key)). Spec: Nonce_KEK/Nonce_Key in Terminology; figure and flow renumbered 1–8 with the nonces (optional); new section "Use of Nonces in Exchanged Evidence" (#evidence-nonce): policy decides; a nonce proves the Evidence is newer than the nonce, not the age of the KEK; RECOMMENDED that the two differ; each nonce comes from the party verifying that Evidence; the producing HSM MUST report an agreed nonce unchanged and a verifier expecting one MUST reject Evidence without it (restored from the previous text). Verification of Evidence(KEK) gained steps 4 (Nonce_KEK) and 5 (local policy, device-bound). Other edits from the same commit: the AK certificate rule now covers Evidence(KEK) and Evidence(Key); the ML-DSA "seed SHOULD" rule and the "KEK spki MUST be the profile's KEM" wording are removed (the `kem` field rule still requires it); ingestion no longer repeats the inspection checks; generation reordered (8 steps). New section "Computation of the AAD from authAttrs" (#aad-computation, RFC 5083 §2.2), filled in from the user's TBD. Cross-references fixed (spki comparison = ingestion step 3; expected source = inspection step 5). Code: no change needed (`build_kek_evidence(nonce=)`, `verify_kek_evidence(expected_nonce=)`, `generate(nonce=)`, `Policy.expected_nonce` already exist). |
| 2026-11-25 | **New spec section "HSM Functions"** (#hsm-functions, after Algorithm Profiles; user). Overview of GeneratePACKeM (#generate-packem: UUID_KeyS, Evidence(KEK), Nonce_Key → PACKeM message) and IngestPACKeM (#ingest-packem: message, UUID_KEK → UUID_KeyT). Both functions are out of scope. "Aspects Left to the Vendor" (#vendor-aspects): interface, operator authentication and authorization including quorum/dual control, export/import policy, whether GeneratePACKeM verifies Evidence(KEK) and whether IngestPACKeM repeats the inspection checks, trust-anchor configuration, KEK management and detection of repeated ingestion. Overview, Verification of Evidence(KEK), Generation, Ingestion, Authorization and Quorum, KEK lifetime and Freshness now point to it. No code change. |
| 2026-11-25 | **`UUID_Kek` renamed `UUID_KEK`** (user), matching Evidence(KEK) and Nonce_KEK. Updated in the spec (Terminology, figure, flow, Evidence(KEK), Ingestion, IngestPACKeM), the PlantUML source `packem_overview.txt`, this plan, the `kek-evidence --kek-id` CLI help and a comment in `profile.py`. `packem_overview.png` still shows the old name until it is regenerated with plantuml. |
| 2026-11-25 | **Security Considerations "Timestamps in Evidence"** (#timestamps, after Freshness; user): a `timestamp` claim in Evidence(KEK) or Evidence(Key) cannot guarantee the time of generation because HSM clocks drift; refers to draft-ietf-rats-pkix-key-attestation §9.6 "Timestamps and HSMs"; verifiers should not rely on it for freshness (nonces do that). No new BCP 14 requirement, no code change. Noted: draft §9.6 also says the HSM clock SHOULD NOT be relied on to enforce expiry, while §5.2.5 lets a device enforce expiry with it; PACKeM's Derivation section requires the Target HSM to carry `expiry` over. |
| 2026-11-25 | **Expiry: carried over, enforcement left to the HSM** (user). Derivation of Key Attributes: the Target HSM MUST carry `expiry` over and MUST NOT record a later one (rounded down for coarser attributes such as CKA_END_DATE); whether and how it enforces the expiry, including refusing an already-expired key, is left to the HSM (refers to draft §9.6 on clock drift). This removes the former "a Target HSM SHOULD NOT ingest a key whose expiry has already passed". "Aspects Left to the Vendor" lists expiry enforcement. The verifier's `Policy.reject_expired` (default true, CLI `--allow-expired`) is unchanged: it is a policy of the party running the verifier, with the verifier's own clock, not a format rule. |
| 2026-11-27 | **"Migrated Key" renamed "Migrating Key"** (user). Spec: the remaining "Migrated Key" and "migrated key" occurrences (Terminology, Format, Encrypted Content, Abstract/Introduction, Overview). Code: report heading "Migrating key:", error and policy messages, CLI help, docstrings and comments; `examples.Examples.migrated_key` → `migrating_key`; tests renamed and their `match=` strings updated; the two example verification reports edited by hand to the new heading. Also `docs/pkic_cm/threats.txt` and the PlantUML source (`packem_overview.png` is stale until regenerated). Example files renamed the same day (user): `migrated-key.key` → `migrating-key.key`, `migrated-key.spki.pem` → `migrating-key.spki.pem` (git mv, content unchanged; spec `{::include}`, `examples.py` file map and README table, examples README, `tests/test_cli.py`). Kept on purpose: the seed label `source/migrated-key` (changing it would change the example key); history entries in this log. 76 tests pass; `test_oids.py::test_packem_oids_are_under_fictitious_arc` fails, unrelated and already failing at HEAD (`oids.FICTITIOUS_ROOT` does not exist). |
| 2026-11-27 | **PACKeM OIDs moved to the PKI Consortium CM WG arc** (user): `oids.FICTITIOUS_ROOT` (`1.3.6.1.4.1.32473`, RFC 5612) replaced by `oids.PKIC_CMWG_ROOT` = `1.3.6.1.4.1.64279.2.1` (PKI Consortium PEN 64279, CM WG arc); `id-packem` = `1.3.6.1.4.1.64279.2.1.1`, sub-arcs unchanged (§3.1). ASN.1 arc names (user): `pkic(64279) workgroups(2) cryptomodule(1)`. Spec: IANA Considerations (no IANA actions; arc described; the editor's note now only covers the Evidence draft's placeholder OIDs), ASN.1 module identifiers, RFC 5612 reference removed. Code: oids.py docstring/comments; `test_packem_oids_are_under_pkic_cmwg_arc`. CLAUDE.md updated. Examples regenerated (the PACKeM message carries `id-aa-packem-evidence`). |
| 2026-11-27 | **IANA Considerations section removed from the spec** (user). Its content (no IANA actions; the PKI Consortium CM WG arc; the editor's note that the Evidence draft's OIDs, arc 1.3.6.1.5.5.999 and `id-kp` 999, are placeholders) is no longer in the spec; the arc is still visible in the ASN.1 module. |
| 2026-11-27 | **"Private key" becomes "sensitive key" as a concept, terminology only** (user chose terminology only over adding symmetric keys). Spec: new Terminology entry "Sensitive Key" (a key whose value must remain confidential; in this specification, the private key of an asymmetric key pair, as a `OneAsymmetricKey`); Migrating Key is "the sensitive key transferred by a PACKeM message"; Abstract, Introduction, Algorithm Profiles and the authentication-tag consideration use "sensitive key". Kept where "private key" is technical: the KEK private key, the private key format inside `OneAsymmetricKey`, the `spki` claim being the public key of the private key, the examples appendix (test keys, KEK Private Key, the ML-DSA-44 private key). Format and verifier checks unchanged. Code: binding error message and `generate --key` / `verify --out-key` help. Supporting symmetric keys (e.g. RFC 6031, a binding other than `spki`) would be a format change, not done. |
| 2026-11-27 | **`.venv` recreated** (user): it had been copied from the old `jp_work/packem` location, so its scripts (`packem`, `pip`, `pytest`), activate files and the editable install of `packem` pointed there. Rebuilt with `python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"` (cryptography 50.0.2, asn1crypto 1.5.1, pytest 9.2.0, same versions); `packem` now imports from this project's `src/`. 77 tests pass. |
| 2026-11-27 | **Scope widened from HSMs to cryptographic modules (CMs)** (user chose both recommendations). (A) A CM is any cryptographic module (FIPS 140-3 / ISO/IEC 19790: hardware, software or firmware) that can produce Evidence per draft-ietf-rats-pkix-key-attestation and, as a Target CM, hold a KEK whose private key never leaves it; the draft's term HSM corresponds to CM. (B) Roles are "Source CM" / "Target CM". Spec: Terminology entry "Cryptographic Module (CM)" (FIPS140-3 and ISO19790 informative references added), Abstract, Introduction (HSMs, smart cards, cloud key management services), keyword "cryptographic module", figure headers, every generic "HSM" → "CM", "HSM Functions" → "CM Functions" (#cm-functions). New Security Considerations "Assurance of Cryptographic Modules" (#cm-assurance): assurance depends on the CM type, `device-bound` on a software module binds to a software instance, the Exporting Operator's policy should consider the Target CM type; Algorithm Choices: confidentiality is no stronger than the Target CM's protection of the KEK. Code/docs: SourceHSM/TargetHSM → SourceCM/TargetCM in report text, CLI help, docstrings, tests, PlantUML (PNG regenerated), examples README, threats.txt (back to CM: reverses the 2026-11-13 "HSM replaces CM" terminology decision), CLAUDE.md; example report renamed `packem-report-target-cm.txt`. The example devices stay HSMs ("Example Source HSM …"). Examples regenerated, 77 tests pass, spec renders with kdrfc (no undefined references). |
| 2026-11-27 | **Writing rule: no "whose" for non-human entities** (user; PLAN §7.1). Rephrased the four occurrences in the spec (Cryptographic Module and Sensitive Key definitions, expiry in Derivation of Key Attributes, Assurance of Cryptographic Modules) and the `verify --allow-expired` help. |
| 2026-11-27 | **Figure 1 simplified** (user): the a/b/c sub-steps of steps 6 and 8 removed from the figure (their text is in the flow list), "8. Ingest" → "8. IngestPACKeM", the Source CM–Target CM gap narrowed so the figure is 64 characters wide (xml2rfc no longer drops its indentation). The flow list's sub-steps, written "a."/"b.", rendered as one run-on paragraph; they are now bullet lists and point to GeneratePACKeM/IngestPACKeM (#generate-packem, #ingest-packem). |
| 2026-11-27 | **Writing rule: aasvg arrows need at least two dashes** (user; PLAN §7.1): `->` renders incorrectly in PDF. Figure 1 step 3 return arrow changed from `--- Evidence(KEK) ->` to `-- Evidence(KEK) -->`; no other short arrow in the spec. |
| 2026-11-27 | **Writing rule extended: plain aasvg lines need at least three dashes** (user; PLAN §7.1): `--` renders incorrectly in PDF. Figure 1's step 3 return arrow is now `--- Evidence(KEK) -->`; the Target CM–Importing Operator column was widened from 20 to 21 characters (figure 65 wide), and `UUID_KEK` / `UUID_KeyT` arrows lengthened to match. All dash runs checked by script. |
| 2026-11-27 | **The user commits manually** (PLAN §8): never commit or offer to commit; check `git status` instead of asking. |
| 2026-11-27 | **Unused-reference warnings cleared.** RFC 7942: no longer cited since commit 2044dc7 replaced "to be removed before publication, following {{RFC7942}}" with an editor's note; reference entry removed. RFC 5912: was cited only in an ASN.1 comment; the ASN.1 Module appendix now opens with a sentence citing it (ATTRIBUTE class) and the Evidence draft (Evidence type), and notes that the draft's module identifier is a placeholder until IANA assigns it (restores part of the note removed with the IANA section). |
| 2026-11-27 | **Spec ↔ verifier audit** (35 BCP 14 paragraphs checked against `artifact.check_packem_framing`, `profile.examine`, `profile.verify_kek_evidence`, `evidence.verify_evidence`). Gaps fixed: (1) Evidence(KEK) `sensitive`, if present, MUST be true: now rejected when false; (2) Evidence(KEK) `identifier`, if present, MUST be UUID_KEK: `verify_kek_evidence(expected_identifier=)`, CLI `verify-kek --kek-id`, `generate --kek-id`; (3) Evidence(Key) `identifier`, if present, MUST be UUID_KeyS: `Policy.expected_key_identifier`, CLI `verify --expect-key-id` (both identifiers are checkable only against a known value); (4) Ingestion step 1, `rid` designates the KEK: `examine` rejects a mismatched rid before decrypting (with a KEK private key; not with a decapsulate callback). Also `generate --kek-nonce` (Source CM checks Nonce_KEK). Drift fixed: derived attribute `expiry (enforced)` → `expiry (carried over)` (example reports edited by hand). Not changed, pending the user: `Policy.reject_expired` defaults to true although the spec now leaves expiry enforcement to the CM and policy is otherwise opt-in; `CKA_NEVER_EXTRACTABLE=false` is still derived although the spec no longer lists it; `ukm` SHOULD be absent is not reported. 80 tests pass. |
| 2026-11-27 | **Audit follow-ups** (user). (1) Expired-key rejection is opt-in: `Policy.reject_expired` defaults to false; CLI `verify --reject-expired` replaces `--allow-expired` (the spec leaves expiry enforcement to the CM). (2) `CKA_NEVER_EXTRACTABLE` is no longer derived or reported: it has different meanings in different CMs, so PACKeM does not deal with it (spec already silent). Example reports edited by hand (the default-policy line "policy: not expired" and the CKA_NEVER_EXTRACTABLE line removed). `ukm`: see the next entry. |
| 2026-11-27 | **`ukm` reported, rejection opt-in** (user). The spec says KEMRecipientInfo `ukm` SHOULD be absent (RFC 9629 lets implementations that do not support it stop processing; PACKeM gives it no meaning and has its own freshness through the Evidence nonces). A present `ukm` is accepted and fed to the KDF as before, but now reported: a WARNING in the structure check and a `ukm` line in the message description. `Policy.reject_ukm` / CLI `verify --reject-ukm` rejects it. `build_artifact(ukm=)` exists for tests only. The audit's open points are all closed. |
| 2026-11-28 | **Review items A1–A3 applied** (user). A1: the Evidence section opening no longer says PACKeM places no requirement on `identifier`; it is not required or relied on, and when present designates the key on the CM that produced the Evidence. A2 (user kept SHOULD NOT): Terminology, Overview step 8 and Ingestion step 5 now say UUID_KeyT is assigned independently of UUID_KeyS, and the values are unrelated unless the Target CM reuses UUID_KeyS. A3: the `id-aa-packem-evidence` attribute has Evidence(Key) as its value (not "a value containing"). No code change (the verifier never assigns UUID_KeyT). |
| 2026-11-28 | **Review items B1–B5 applied** (user). B1: Introduction uses Migrating Key, Source CM, Target CM ("source platform" → Source CM; Abstract left lowercase). B2: the RATS term Verifier is capitalized throughout (8 uses, incl. "PACKeM Verifier"). B3: generic "platform" → CM (Evidence(KEK) platform-element bullet, nonce section, vendor aspects, KEK attestation); "platform element" and "platform claims" kept. B4: "the Evidence specification" → {{I-D.ietf-rats-pkix-key-attestation}} (3 uses). B5: unused "Relying Party" removed from Terminology. |
| 2026-11-28 | **Review item B6 rejected** (user): "a key of their choosing" stays; "their" is used for a human of unknown gender. Writing rule added (PLAN §7.1). |
| 2026-11-28 | **Review items C1–C4 applied** (user). C1: lowercase "must" that read like requirements → "needs to" / "need to" (Evidence(KEK) platform-element bullet, Visibility of Evidence twice); "Evidence(Key) must be readable" (rationale) and the editor's note kept. C2: Evidence(KEK) purpose bullet has one MUST ("…the `purpose` claim, with exactly one purpose…"). C3: both Evidence sections use "the `X` claim", "with the following requirements:", "contain" (not "include"), and list items ending in ";" with a final ".". C4: Algorithm Profiles bullets both read "with an algorithm profile of lower security strength than…". No change of meaning. |
| 2026-11-29 | **Review items D1–D9 applied** (user). D1: Introduction "no CMS `SignedData` layer: proof of origin comes from the attestation key's signature on Evidence(Key)". D2: Overall Structure "with the `contentType` `id-ct-authEnvelopedData` and an `AuthEnvelopedData` as its content". D3 (modified by the user): Encrypted Content keeps "be it from an approved standard (e.g., RFC 9935), or a bilateral agreement between the vendors of the Source and Target CMs". D4 rejected by the user: Overview step 1 keeps "This is an optional step." D5: Derivation last bullet kept informative: "other claims of Evidence(Key) can be mapped to attributes of the imported key in the same way" (no new MAY). D6: editor's note "not certain whether", `ASSIGNED` in backticks (meaning still to be defined). D7: Substitution cites {{evidence-nonce}}. D8: Examples "The Migrating Key, an ML-DSA-44 private key:" and "with UUID_KEK 6f1d...". D9: double blank line, stray line break in KEK reuse, Abstract rewrapped. No code change. |
| 2026-11-29 | **Review item E3 rejected** (user): the author is Canadian; mixed British/American spelling follows Canadian usage and stays. Writing rule added (PLAN §7.1). |
| 2026-11-29 | **Review item E1 applied** (user). "Computation of the AAD from authAttrs" (#aad-computation) moved from Processing to PACKeM Message Format, right after "Authenticated Attributes" and before "The id-aa-packem-evidence Attribute". Text unchanged; cross-references are by anchor. |
| 2026-11-29 | **Review item E2 applied** (user). Processing lists all in the third person: Verification of Evidence(KEK) ("The Verifier, the Exporting Operator or the Source CM, performs the following steps: Verifies…, Checks…, Applies…"; "should ensure" → "checks") and Inspection ("The Verifier: Checks…, Verifies…"; the labels Structure/Nonce/Expected source dropped). Step numbers unchanged (step 5 of Inspection still cited by Substitution). No change of meaning. |
| 2026-11-29 | **Identifier paragraph moved** (user: it is not terminology). The closing paragraph of Terminology (identifiers assigned independently, unique per CM, UUID_KeyS/UUID_KeyT unrelated unless reused) is now a paragraph of Ingestion by the Target CM, after "The Target CM MUST NOT create the key…". Supersedes the previous row, which had moved only its last sentence into step 5. |
| 2026-11-07 | **The spec is not IETF work** (user): it is a contribution of the PKI Consortium Crypto Module WG (CM WG); the IETF tools are only used to render it. Front matter: `ipr: none` (removes the IETF Status of This Memo and IETF Trust copyright boilerplate; verified with xml2rfc 3.35.0), `workgroup: PKI Consortium CM WG`, and a `note_Copyright_Notice`: copyright held by the document authors. `category: std` (Standards Track) is kept: confirmed as the correct category by the user. |
| 2026-11-06 | **New PACKeM OIDs** are created for this effort. For the PoC they are allocated from a fictitious arc, `1.3.6.1.4.1.32473.1` (RFC 5612 documentation PEN). See §3.1. |

## 10. Status / next steps

- [x] Gather and summarize the specs (RFC 5652, RFC 9939, key-attestation draft).
- [x] Scaffold the project: pyproject, venv, CLI, `oids.py`.
- [x] ASN.1 schemas (Evidence, AuthEnvelopedData, KEMRecipientInfo).
- [x] Evidence build, parse and verify; the draft's Appendix A vectors verify to its RootCA.
- [x] Artifact generation (AuthEnvelopedData + KEMRI ML-KEM-1024 + AES-256-GCM, Evidence in authAttrs).
- [x] Artifact verification, policy and key binding; the RFC 9936 Appendix C vector decrypts.
- [x] CLI (`demo-setup`, `nonce`, `generate`, `verify`, `dump`) and 47 passing tests.
- [x] 2026-11-07: realigned to the overview diagram (Evidence(KEK), optional nonce, generic verifier).
- [x] 2026-11-07: first full draft of the spec, with generated examples.
- [ ] User review of the spec, especially the proposed MUSTs (decision log 2026-11-07).
- [ ] Open questions §6: 8 (migratable-key claims), 9 (existing write-up), 12 (Evidence(KEK) contents).
- [x] 2026-11-27: kramdown-rfc + xml2rfc installed; the spec renders from `docs/packem/` with `kdrfc -h -t packem-spec.md`, no xml2rfc warnings.
- [ ] **Pending: spec language and consistency review (proposed 2026-11-27, not applied).** The user liked many items
  and will choose later. Items (A2 and E3 need a user choice):
  - [applied 2026-11-28] A1. "Evidence Exchanged by the Parties" says PACKeM places no requirement on `identifier`, but both Evidence
    sections now say "if present, MUST be UUID_KEK / UUID_KeyS": reword the opening (identifier not required, not
    relied on; when present it designates the key on the CM that produced the Evidence).
  - [applied 2026-11-28, user chose: keep SHOULD NOT and soften] A2. Ingestion step 5 is now SHOULD NOT (reuse of the identifier claim allowed), yet Terminology says UUID_KeyS and
    UUID_KeyT "are unrelated", Overview step 8 and Ingestion say "independent". Choose: back to MUST NOT, or soften to
    "assigned independently of UUID_KeyS".
  - [applied 2026-11-28] A3. Authenticated Attributes: "with a value containing Evidence(Key)" contradicts "not wrapped" -> "with
    Evidence(Key) as its value".
  - [applied 2026-11-28] B1. Introduction: use Source CM / Target CM / Migrating Key (abstract may stay lowercase); "source platform" too.
  - [applied 2026-11-28] B2. "Verifier" (RATS, 3x) vs "verifier" (8x) and "PACKeM verifier": use capitalized Verifier.
  - [applied 2026-11-28] B3. Generic "platform" -> CM ("the platform or CM", "another platform", "destination platform", "binds the KEK to
    its platform"); keep "platform element/claims".
  - [applied 2026-11-28] B4. "the Evidence specification" (3x) -> {{I-D.ietf-rats-pkix-key-attestation}}.
  - [applied 2026-11-28] B5. "Relying Party" imported in Terminology but unused: remove.
  - [rejected 2026-11-28 by the user: "their" is used for a human of unknown gender] B6. Attacker pronoun: "of their choosing" (Substitution) -> "of its choosing" (7x "its own" elsewhere).
  - [applied 2026-11-28] C1. Lowercase "must" that reads as a requirement: "The Exporting Operator must ensure" (Evidence(KEK)), "must
    rely", "must protect it" (Visibility) -> "needs to" / "need to".
  - [applied 2026-11-28] C2. Evidence(KEK): "MUST contain the claim `purpose`: MUST contain exactly one purpose" -> one MUST.
  - [applied 2026-11-28] C3. Evidence(KEK)/(Key) parallel wording: "the claim `spki`" vs "the `spki` claim"; "considerations" vs
    "consideration"; list items ending in a mix of ";" and ".".
  - [applied 2026-11-28] C4. Algorithm Profiles: the two bullets "associated with a lower security strength" / "with a lower security
    strength" -> "of lower security strength than" in both.
  - [applied 2026-11-29] D1. Introduction: "has no SignedData layer as the proof of origin is provided by" -> "...layer: proof of origin
    comes from the attestation key's signature on Evidence(Key)."
  - [applied 2026-11-29] D2. Overall Structure: "with a contentType of ... and where the content is" -> "with the contentType
    id-ct-authEnvelopedData and an AuthEnvelopedData as its content".
  - [modified 2026-11-29 by the user: kept original wording, "bilateral agreement between the vendors of the Source and Target CMs"] D3. Encrypted Content: "be it from an approved standard (e.g., RFC 9935), or a bilateral agreement between the
    Source and Target CMs" (RFC 9935 is ML-KEM; CMs do not agree; cite properly) -> "as defined for that algorithm,
    for example in {{RFC9881}} for ML-DSA or {{RFC9935}} for ML-KEM, or as agreed between the parties."
  - [rejected 2026-11-29 by the user: "This is an optional step." kept] D4. Overview step 1: drop "This is an optional step." (repeats the sentence above the list).
  - [applied 2026-11-29] D5. Derivation, last bullet "other purposes and attributes can be transferred using this method." is unclear ->
    e.g. "other claims of Evidence(Key) MAY be mapped to attributes of the imported key in the same way" (adds a MAY;
    or keep it informative).
  - [applied 2026-11-29] D6. Editor's note: "not certain as whether" -> "not certain whether"; clarify "ASSIGNED" (backticks if a
    capability name).
  - [applied 2026-11-29] D7. Substitution: "Nonce values agreed between the operators ({{freshness}})" -> {{evidence-nonce}}.
  - [applied 2026-11-29] D8. Examples: "The ML-DSA-44 private key that is migrating:" -> "The Migrating Key, an ML-DSA-44 private key:";
    "KEK with identifier 6f1d..." -> "with UUID_KEK 6f1d...".
  - [applied 2026-11-29] D9. Cosmetic: double blank line after Overview step 8; stray line break in Freshness ("copies of the" /
    "Migrating Key"); very long second line of the Abstract.
  - [applied 2026-11-29] E1. Move "Computation of the AAD from authAttrs" from Processing to just after "Authenticated Attributes".
  - [applied 2026-11-29] E2. (optional) Processing list styles differ: imperative (Verification of Evidence(KEK)), third person
    (Generation, Ingestion), labels (Inspection): third person throughout.
  - [rejected 2026-11-29 by the user: Canadian author, mixed spelling follows local usage] E3. Spelling: "favour" is the only British spelling among American ones; the user prefers "Acknowledgements".
    Choose a convention, or leave as is.
- [ ] Remaining to-dos to review with the user (2026-11-27 review): duplicate BCP 14 references (remove `RFC2119:` /
  `RFC8174:` from the YAML normative list, kramdown-rfc notice); open questions §6.8, §6.12, §6.9 (probably close);
  MUSTs proposed 2026-11-07; editor's notes (OneAsymmetricKey.attributes, migratable keys, ASSIGNED purpose).
- [ ] Composite KEM recipients (draft-ietf-lamps-pq-composite-kem): add to `kem.KEMS`.
- [ ] Decide whether to report the OpenSSL `authAttrs` tagging bug upstream.
- [ ] Possible: HSM-side decapsulation hook (`open_artifact(decapsulate=...)` already exists).
- [x] ASN.1 module `PACKeM-2026` (`id-mod-packem-2026`) in the spec appendix.
