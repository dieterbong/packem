---
title: "PACKeM: Platform-Agnostic Cryptographic Key Migration Message Format"
abbrev: "PACKeM"
category: std
docname: draft-jpfiset-packem-latest
submissiontype: IETF
v: 3
ipr: none
area: Security
workgroup: PKI Consortium CM WG
keyword:
 - key migration
 - cryptographic module
 - HSM
 - CMS
 - attestation
 - post-quantum
author:
 -
    fullname: Jean-Pierre Fiset
    ins: JP Fiset
    organization: Crypto4A Inc.
    email: jp@crypto4a.com
 -
    fullname: Jim Goodman
    organization: Crypto4A Inc.
    email: jimg@crypto4a.com
 -
    fullname: Zsolt Rózsahegyi
    ins: Zs. Rózsahegyi
    organization: I4P Informatics Ltd
    email: zsolt.rozsahegyi@i4p.com
 -
    fullname: Dieter Bong
    organization: Utimaco IS GmbH
    email: Dieter.Bong@utimaco.com

normative:
  RFC2119:
  RFC8174:
  RFC5083:
  RFC5084:
  RFC5280:
  RFC5652:
  RFC5958:
  RFC9629:
  RFC9935:
  RFC9936:
  RFC9939:
  RFC8619:
  RFC3394:
  RFC3565:
  RFC5912:
  RFC9881:
  I-D.ietf-rats-pkix-key-attestation:
  FIPS203:
    title: "Module-Lattice-Based Key-Encapsulation Mechanism Standard"
    target: https://doi.org/10.6028/NIST.FIPS.203
    author:
      org: National Institute of Standards and Technology
    date: 2024-08
  FIPS204:
    title: "Module-Lattice-Based Digital Signature Standard"
    target: https://doi.org/10.6028/NIST.FIPS.204
    author:
      org: National Institute of Standards and Technology
    date: 2024-08

informative:
  RFC7468:
  RFC9334:
  I-D.ietf-lamps-pq-composite-kem:
  PKIC:
    title: "PKI Consortium Crypto Module Working Group"
    target: https://pkic.org/wg/crypto-module/
    author:
      org: PKI Consortium
  SP800-57:
    title: "Recommendation for Key Management: Part 1 - General"
    target: https://doi.org/10.6028/NIST.SP.800-57pt1r5
    author:
      org: National Institute of Standards and Technology
    seriesinfo:
      NIST Special Publication: 800-57 Part 1 Revision 5
    date: 2020-05
  PKCS11:
    title: "PKCS #11 Specification Version 3.1"
    target: https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.1/pkcs11-spec-v3.1.html
    author:
      org: OASIS
    date: 2023
  FIPS140-3:
    title: "Security Requirements for Cryptographic Modules"
    target: https://doi.org/10.6028/NIST.FIPS.140-3
    author:
      org: National Institute of Standards and Technology
    seriesinfo:
      FIPS PUB: 140-3
    date: 2019-03
  ISO19790:
    title: "Information technology - Security techniques - Security requirements for cryptographic modules"
    author:
      org: ISO/IEC
    seriesinfo:
      ISO/IEC: 19790:2012
    date: 2012

--- abstract

This document specifies PACKeM, a message format for migrating a sensitive key
from one cryptographic module (CM), such as a Hardware Security Module (HSM),
to another, possibly from a different vendor. A PACKeM message is a
Cryptographic Message Syntax (CMS) AuthEnvelopedData that carries the
sensitive key, as a PKCS #8 OneAsymmetricKey, encrypted to a
key-encryption key (KEK) of the target CM using a Key
Encapsulation Mechanism (KEM). The message also carries attestation Evidence
describing the migrating key and the source CM, as an authenticated but
unencrypted attribute. The importing side can therefore inspect and appraise
the Evidence before decryption, and the target CM can derive the attributes of
the imported key from it.

--- note_Copyright_Notice

Copyright (c) 2026 the persons identified as the document authors. All rights
reserved.

--- middle

# Introduction

Organizations operating cryptographic modules (CMs), such as Hardware
Security Modules (HSMs), smart cards or cloud key management services,
occasionally need to migrate a sensitive key from one CM to another in a
variety of scenarios such as the refreshing of hardware, changing to another
vendor, performing disaster recovery, or during the consolidation of
clusters. Today these migrations rely on vendor-specific backup formats that
only work when migrating between modules from the same vendor, or on manual
key ceremonies.

PACKeM (Platform-Agnostic Cryptographic Key Migration) defines a single,
vendor-neutral message that:

* carries the sensitive key in the standard PKCS #8 `OneAsymmetricKey`
  structure {{RFC5958}} using the content type assigned by {{RFC9939}};
* protects the key with a Key Encapsulation Mechanism (KEM) through the CMS
  `KEMRecipientInfo` {{RFC9629}}. The algorithms are those of an algorithm
  profile ({{algorithms}}); the Minimal PACKeM Profile uses the post-quantum
  ML-KEM {{FIPS203}} {{RFC9936}};
* carries Evidence in the format of {{I-D.ietf-rats-pkix-key-attestation}}.
  This Evidence, Evidence(Key), describes the Migrating Key (public key,
  purposes, protection attributes) and the Source CM (serial number, claims
  about compliance). It is signed by an attestation key of the Source CM;
* binds Evidence(Key) to the encrypted key, while leaving it readable
  without decryption, by placing it in the authenticated attributes of a CMS
  `AuthEnvelopedData` {{RFC5083}}.

The Target CM is itself attested: the KEK to which the key is encrypted is
described by another Evidence, Evidence(KEK), produced earlier by the Target
CM.
The exporting side (the Exporting Operator or the Source CM) verifies
Evidence(KEK) before releasing the key.

PACKeM deliberately has no CMS `SignedData` layer: proof of origin comes from
the attestation key's signature on Evidence(Key).

This work is undertaken as a contribution of the Crypto Module Working Group
(CM WG) of the PKI Consortium {{PKIC}}.

## Requirements Notation

{::boilerplate bcp14-tagged}

# Terminology

This document uses the terms Attester, Verifier, Evidence and Claim as
defined in {{RFC9334}}, and the terms attestation key (AK), element
and claim as used in {{I-D.ietf-rats-pkix-key-attestation}}.

Cryptographic Module (CM):
: A set of hardware, software or firmware that implements cryptographic
  functions and protects the keys it holds {{FIPS140-3}} {{ISO19790}}.
  Hardware Security Modules (HSMs), smart cards, USB tokens and Trusted
  Platform Modules (TPMs) are examples of CMs. In this specification, a CM is
  any cryptographic module that can produce Evidence as specified by
  {{I-D.ietf-rats-pkix-key-attestation}} and, as a Target CM, hold a KEK with
  a private key that never leaves it. {{I-D.ietf-rats-pkix-key-attestation}} uses the
  term HSM for the modules that produce Evidence; in this document, that term
  corresponds to CM.

Source CM:
: The CM holding the key to be migrated. It is the Attester for Evidence(Key).

Target CM:
: The CM receiving the Migrating Key. It is the Attester for Evidence(KEK).

Exporting Operator:
: The party operating the Source CM.

Importing Operator:
: The party operating the Target CM.

Sensitive Key:
: A key with a value that must remain confidential, and that a CM protects
  accordingly. In this specification, a sensitive key is the private key of
  an asymmetric key pair.

Migrating Key:
: The sensitive key transferred by a PACKeM message.

KEK:
: Key-encryption key. In PACKeM this is a KEM key pair generated inside the
  Target CM for the purpose of importing keys. Its private key never leaves
  the Target CM.

Evidence(KEK):
: Evidence produced by the Target CM describing the KEK.

Evidence(Key):
: Evidence produced by the Source CM describing the Migrating Key.

PACKeM message:
: The CMS structure defined in {{format}}. Written PACKeM(Key, Evidence(Key))
  in the message flow.

Claims about compliance:
: The platform claims of {{I-D.ietf-rats-pkix-key-attestation}} that report
  whether, and how, a CM operates in a mode compliant with a certification
  or validation scheme: `fipsboot`, `fipsver`, `fipslevel` and `fipsmodule`
  for FIPS 140, and `ccmoduleid`, `ccboot`, `ccscheme`, `ccrequirement` and
  `cceallevel` for Common Criteria. As that document notes, these claims
  report the mode of operation of the CM, not its certification status,
  which a Verifier has to confirm with available endorsements.

UUID_KeyS:
: The identifier of the Migrating Key on the Source CM.

UUID_KeyT:
: The identifier of the Migrating Key on the Target CM, assigned at ingestion.

UUID_KEK:
: The identifier of the KEK located on the Target CM.

Nonce_KEK:
: A nonce supplied by the Exporting Operator and reported in the `nonce`
  claim of Evidence(KEK) ({{evidence-nonce}}).

Nonce_Key:
: A nonce supplied by the Importing Operator and reported in the `nonce`
  claim of Evidence(Key) ({{evidence-nonce}}).

Each CM assigns its key identifiers independently, and each identifier is
unique within the CM that assigned it. UUID_KeyS and UUID_KeyT therefore
identify the same key material on two different CMs. They are unrelated
values, unless the Target CM chooses to reuse UUID_KeyS ({{ingestion}}).

# Overview {#overview}

{{fig-flow}} shows the context in which a PACKeM message is produced and
consumed.

~~~ aasvg
Exporting                 Source     Target             Importing
Operator                    CM         CM                Operator
   |                         |          |                     |
   |--------------------- 1. Nonce_KEK ---------------------->|
   |                         |          |                     |
   |                         |          |<-- 2. Create KEK    |
   |                         |          |--- UUID_KEK ------->|
   |                         |          |                     |
   |                         |          |<-- 3. Request       |
   |                         |          |   Evidence(KEK)     |
   |                         |          |   (UUID_KEK,        |
   |                         |          |    Nonce_KEK)       |
   |                         |          |--- Evidence(KEK) -->|
   |<-------------- 4. Evidence(KEK), Nonce_Key --------------|
   |                         |          |                     |
   | 5. Verify Evidence(KEK) |          |                     |
   |                         |          |                     |
   |--- 6. GeneratePACKeM(   |          |                     |
   |      UUID_KeyS,         |          |                     |
   |      Evidence(KEK),     |          |                     |
   |      Nonce_Key) ------->|          |                     |
   |<---- PACKeM message-----|          |                     |
   |                         |          |                     |
   |------------------- 7. PACKeM message ------------------->|
   |                         |          |  (Evidence(Key)     |
   |                         |          |   inspectable)      |
   |                         |          |                     |
   |                         |          |<-- 8. IngestPACKeM  |
   |                         |          |  (UUID_KEK, msg)    |
   |                         |          |--- UUID_KeyT ------>|
~~~
{: #fig-flow title="PACKeM message flow"}

The nonces Nonce_KEK and Nonce_Key are optional ({{evidence-nonce}}). When
they are not used, steps 1 to 6 proceed without them.

1. The Exporting Operator provides Nonce_KEK to the Importing Operator. This
   is an optional step.
2. The Importing Operator asks the Target CM to create a KEK for import. The
   Target CM returns an identifier for it (UUID_KEK).
3. The Importing Operator requests Evidence(KEK) ({{kek-evidence}}), giving
   the Target CM Nonce_KEK, if used.
4. Evidence(KEK) is conveyed to the Exporting Operator, together with
   Nonce_Key provided by the Importing Operator. The conveyance channel is
   out of scope of this specification.
5. The Exporting Operator verifies Evidence(KEK) ({{verify-kek}}). This
   establishes that the KEK is held by a genuine CM from a vendor the
   Exporting Operator trusts.
6. The Exporting Operator asks the Source CM to produce a PACKeM message for
   the key designated by UUID_KeyS, giving it Evidence(KEK) and Nonce_Key.
   The Source CM, in GeneratePACKeM ({{generate-packem}}):

   * generates Evidence(Key), which reports Nonce_Key;
   * formats the key as PKCS #8 and encrypts it to the KEK;
   * produces the PACKeM message ({{generation}}).

7. The PACKeM message is conveyed to the Importing Operator. Because
   Evidence(Key) is not encrypted, the Importing Operator can appraise the
   Migrating Key before ingesting it ({{inspection}}).
8. The Importing Operator submits the message to the Target CM along with
   UUID_KEK. The Target CM, in IngestPACKeM ({{ingest-packem}}):

   * decrypts the key;
   * verifies the binding to Evidence(Key);
   * derives the attributes of the new key from Evidence(Key)
     ({{ingestion}});
   * creates the key, assigns it an identifier, UUID_KeyT, and returns it.
     The Target CM assigns UUID_KeyT independently of UUID_KeyS.

The functions that operators invoke on CMs (CreateKEK, RequestEvidence,
GeneratePACKeM and IngestPACKeM) are not specified by this document
({{cm-functions}}).

# PACKeM Message Format {#format}

## Overall Structure

A PACKeM message is a CMS `ContentInfo` {{RFC5652}} with the `contentType`
`id-ct-authEnvelopedData` and an `AuthEnvelopedData` {{RFC5083}} as its
content:

~~~ asn1
ContentInfo {
  contentType  id-ct-authEnvelopedData, -- 1.2.840.113549.1.9.16.1.23
  content      AuthEnvelopedData {
    version                   0,
    originatorInfo            -- absent
    recipientInfos            { ori: KEMRecipientInfo },
    authEncryptedContentInfo  {
      contentType                id-ct-privateKeyInfo,
      contentEncryptionAlgorithm e.g., id-aes256-GCM (GCMParameters),
      encryptedContent           AEAD(OneAsymmetricKey)
    },
    authAttrs {
      contentType            id-ct-privateKeyInfo,
      id-aa-packem-evidence  Evidence(Key)
    },
    mac                       authentication tag,
    unauthAttrs               -- absent
  }
}
~~~
{: #fig-structure title="PACKeM message structure (informal)"}

A PACKeM message:

* MUST be a `ContentInfo` with `contentType` `id-ct-authEnvelopedData`.
* MUST use `AuthEnvelopedData` `version` 0, as required by {{RFC5083}}.
* MUST NOT include `originatorInfo`.
* MUST contain exactly one `RecipientInfo`, which MUST be an
  `OtherRecipientInfo` with `oriType` `id-ori-kem` carrying a
  `KEMRecipientInfo` ({{recipient}}).
* MUST carry the Migrating Key as described in {{content}}.
* MUST use the algorithms of one algorithm profile ({{algorithms}}).
* MUST include `authAttrs` as described in {{auth-attrs}}.
* SHOULD NOT include `unauthAttrs`. A recipient MAY ignore `unauthAttrs`.

The message is DER encoded. When a textual representation is needed, the PEM
encoding of {{RFC7468}} with the label "CMS" is used.

## Encrypted Content {#content}

The `authEncryptedContentInfo.contentType` MUST be `id-ct-privateKeyInfo`
{{RFC9939}}. The plaintext of `encryptedContent` is the DER encoding of a
`OneAsymmetricKey` {{RFC5958}} (also known as `PrivateKeyInfo`) holding the
Migrating Key.

The private key format inside `OneAsymmetricKey` is the one defined for the
algorithm of the Migrating Key, be it from an approved standard (e.g.,
RFC 9935), or a bilateral agreement between the vendors of the Source and
Target CMs.

`OneAsymmetricKey.attributes` MAY be present. They are confidential and are
not used for attribute derivation; Evidence(Key) is authoritative
({{ingestion}}).

Editor's note: `OneAsymmetricKey.attributes` could be used to complement the
information found in Evidence(Key). This might be useful to minimize the
exposure of information, since Evidence(Key) is readable by anyone who sees
the PACKeM message, while `OneAsymmetricKey.attributes` is encrypted with the
key. On the other hand, Evidence(Key) provides a much stronger bond between
the key and its attributes: it is signed by an attestation key of the Source
CM and bound to the key by its `spki` claim, whereas
`OneAsymmetricKey.attributes` is only protected by the content encryption,
using a key chosen by the sender.

## Content Encryption {#cea}

The `contentEncryptionAlgorithm` and its parameters MUST be those of the
algorithm profile ({{algorithms}}). As required by {{RFC5083}}, it is an
authenticated-encryption algorithm. The content-encryption key (CEK) is
generated at random for each message, with the length required by that
algorithm. The `mac` field carries the authentication tag.

## Recipient Information {#recipient}

The single `RecipientInfo` is a `KEMRecipientInfo` {{RFC9629}} that conveys
the CEK to the KEK:

`version`:
: MUST be 0.

`rid`:
: MUST use the `subjectKeyIdentifier` alternative. The value is computed from
  the KEK public key as the SHA-1 hash of the value of the BIT STRING
  `subjectPublicKey` in the KEK's SubjectPublicKeyInfo. This is method 1 of
  {{Section 4.2.1.2 of RFC5280}}. The KEK SubjectPublicKeyInfo is the `spki`
  claim of Evidence(KEK) ({{kek-evidence}}). No certificate is involved.

`kem`:
: MUST be the KEM of the algorithm profile ({{algorithms}}). It is the
  algorithm of the KEK.

`kemct`:
: The KEM ciphertext.

`kdf`:
: MUST be the key-derivation function of the algorithm profile, used as that
  profile specifies.

`kekLength`:
: MUST be the length of the key-encryption key of the algorithm profile.

`ukm`:
: SHOULD be absent.

`wrap`:
: MUST be the key-wrap algorithm of the algorithm profile.

`encryptedKey`:
: The CEK wrapped with the derived key-encryption key.

## Authenticated Attributes {#auth-attrs}

`authAttrs` MUST be present and MUST contain exactly the following two
attributes, each with exactly one value:

1. `contentType` ({{Section 11.1 of RFC5652}}), with the value
   `id-ct-privateKeyInfo`;
2. `id-aa-packem-evidence` ({{evidence-attr}}), with Evidence(Key) as its
   value.

As required by {{RFC5083}}, `authAttrs` is DER encoded. Its encoding, with the
SET OF tag substituted for the `[1]` IMPLICIT tag, is the additional
authenticated data (AAD) of the authenticated-encryption operation
({{aad-computation}}). Any modification of
Evidence(Key), of the ciphertext, or of the content type therefore causes
decryption to fail.

Attributes in `authAttrs` are not encrypted. This is a requirement of PACKeM:
Evidence(Key) must be readable by the Importing Operator without access to the
KEK.

## Computation of the AAD from authAttrs {#aad-computation}

The additional authenticated data (AAD) of the content-encryption algorithm
is computed from `authAttrs` as specified in {{Section 2.2 of RFC5083}}:

1. Take the DER encoding of the `authAttrs` field. As for any DER SET OF, the
   attributes are sorted by their encodings.
2. Replace its `[1]` IMPLICIT tag (octet 0xA1) with the universal SET OF tag
   (octet 0x31). The length and content octets are unchanged.

The result is the AAD. The Source CM computes it from the `authAttrs` that it
places in the message; the Target CM computes it from the `authAttrs` as
received in the message.

## The id-aa-packem-evidence Attribute {#evidence-attr}

~~~ asn1
id-aa-packem-evidence OBJECT IDENTIFIER ::= { id-packem-aa 1 }

aa-packemEvidence ATTRIBUTE ::= {
    TYPE Evidence
    COUNTS MAX 1
    IDENTIFIED BY id-aa-packem-evidence }
~~~

The attribute value is the `Evidence` structure of
{{I-D.ietf-rats-pkix-key-attestation}}, unmodified and not wrapped in any
other structure.

# Evidence Exchanged by the Parties {#evidence}

{{I-D.ietf-rats-pkix-key-attestation}} requires every key element to report an
`identifier` claim, and producers of Evidence(KEK) and Evidence(Key) follow
that rule. This specification does not require the `identifier` claim and
does not depend on it: the keys are identified by their `spki` claim. When
present, the claim designates the key on the CM that produced the Evidence
({{kek-evidence}}, {{key-evidence}}). A PACKeM Verifier does not reject
Evidence because a key element lacks an `identifier` claim.

## Evidence(KEK) {#kek-evidence}

Evidence(KEK) is produced by the Target CM and describes the KEK. In addition
to the rules of {{I-D.ietf-rats-pkix-key-attestation}}, it:

* MUST contain exactly one key element describing the KEK, with the
  following requirements:
  * it MUST contain the `spki` claim: the KEK public key;
  * it MUST contain the `purpose` claim, with exactly one purpose determined
    by the KEK algorithm: `decapsulate` when the KEK is a KEM key, or
    `unwrap` when the KEK is a key-wrapping or key-transport key. No other
    purpose is acceptable. Since {{recipient}} only allows KEMs, the purpose
    is `decapsulate` for every algorithm profile of this specification;
  * it SHOULD contain the `device-bound` claim with the value true, to report
    that the KEK is bound to the Target CM (see {{kek-attestation}}). The
    `extractable` claim is therefore not needed. When it is present, its
    value MUST be false;
  * if the `identifier` claim is present, it MUST be UUID_KEK;
  * if the `sensitive` claim is present, it MUST have the value true.
* SHOULD contain a platform element describing the Target CM. The Exporting
  Operator needs to ensure that the CM to which the key is migrated is the
  correct one, and the platform element provides the
  information on which it bases that decision. Which platform claims are
  needed, and how the Exporting Operator decides, are left to policy and are
  out of scope of this specification.
* MUST contain a transaction element, with the following requirements:
  * it MUST contain one `ak-spki` claim per signing attestation key, as
    required by {{I-D.ietf-rats-pkix-key-attestation}};
  * it MAY contain a `nonce` claim (see {{evidence-nonce}});
  * it MAY contain a `timestamp` claim (see {{timestamps}}).

Evidence(KEK) is not part of the PACKeM message. It is consumed by the
Exporting Operator and the Source CM.

## Evidence(Key) {#key-evidence}

Evidence(Key) is produced by the Source CM and describes the Migrating Key. It
is included as part of the PACKeM message. In addition to the rules of
{{I-D.ietf-rats-pkix-key-attestation}}, it:

* MUST contain exactly one key element (`id-evidence-element-key`) describing
  the Migrating Key, with the following requirements:
  * it MUST contain the `spki` claim: the SubjectPublicKeyInfo of the
    Migrating Key. It MUST be the public key corresponding to the private key
    in the encrypted `OneAsymmetricKey`;
  * it MUST contain the `purpose` claim: the purposes of the key;
  * it MAY contain other key claims, for example `sensitive` or
    `extractable`;
  * it MUST NOT report `device-bound` as true, since the migration would
    violate the definition of `device-bound`;
  * if the `identifier` claim is present, it MUST be UUID_KeyS. It is
    informational in nature and has no bearing on the key recovered on the
    Target CM.
* SHOULD contain a platform element describing the Source CM, with the
  `hwserial` claim and the claims about compliance that apply to the Source
  CM.
* MUST contain a transaction element, with the following requirements:
  * it MUST contain one `ak-spki` claim per signing attestation key, as
    required by {{I-D.ietf-rats-pkix-key-attestation}};
  * it MAY contain a `nonce` claim (see {{evidence-nonce}});
  * it MAY contain a `timestamp` claim (see {{timestamps}}).

## Use of Nonces in Exchanged Evidence {#evidence-nonce}

Whether nonces are used when exchanging Evidence, and how they are
distributed between the Importing Operator and the Exporting Operator, is a
policy decision between those two parties and is out of scope for this
document.

A nonce ensures the freshness of the Evidence that reports it: the Evidence
was generated after the nonce. It says nothing about the age of the
information that the Evidence reports. In particular, it does not show that
the KEK is a new key created for this PACKeM exchange.

Evidence(KEK) binds the KEK to the Target CM and reports how the key is
managed and the compliance of the Target CM. Nonce_KEK ensures that this information
was reported after Nonce_KEK was generated. It gives no indication of when the
KEK was generated.

Nonce_Key ensures that Evidence(Key) was generated after Nonce_Key was
generated.

When nonces are used, it is RECOMMENDED that Nonce_KEK and Nonce_Key be
different values. To be effective, Nonce_KEK is generated or obtained by the
Exporting Operator, and Nonce_Key by the Importing Operator: each nonce comes
from the party that verifies the Evidence reporting it.

When the parties have agreed on a nonce, the CM producing the Evidence MUST
report it unchanged in the `nonce` claim of the transaction element: the
Target CM reports Nonce_KEK in Evidence(KEK), and the Source CM reports
Nonce_Key in Evidence(Key). A Verifier that expects a nonce MUST reject
Evidence that does not carry that value ({{verify-kek}}, {{inspection}}). See
also {{freshness}}.

# Processing {#processing}

## Verification of Evidence(KEK) {#verify-kek}

Before a PACKeM message is generated, Evidence(KEK) MUST be verified, either
by the Exporting Operator or by the Source CM. Which of the two performs the
verification depends on the Source CM vendor and on the level of automation
available: the Exporting Operator may verify Evidence(KEK) manually, or the
Source CM may verify it automatically as part of GeneratePACKeM
({{cm-functions}}).

The Verifier, the Exporting Operator or the Source CM, performs the
following steps:

1. Verifies the validity of Evidence(KEK) as specified in
   {{I-D.ietf-rats-pkix-key-attestation}}.
2. Checks that Evidence(KEK) meets the requirements of {{kek-evidence}}.
3. Checks that the information reported in Evidence(KEK) is consistent with
   the attestation key that signed it. For example, when Evidence(KEK)
   reports a given vendor, the Verifier checks that the validated signature
   comes from an attestation key of that same vendor.
4. If Nonce_KEK is used, checks that the `nonce` claim of Evidence(KEK)
   carries that value ({{evidence-nonce}}).
5. Applies local policy, for example on the identity of the Target CM, its
   claims about compliance, or the `device-bound` claim ({{kek-attestation}}).
   The content of this policy is out of scope of this specification.

## Generation by the Source CM with GeneratePACKeM {#generation}

Given the Migrating Key, a verified Evidence(KEK) and, when one is used,
Nonce_Key, the Source CM performs the following steps as part of
GeneratePACKeM ({{generate-packem}}):

1. Extracts the KEK SubjectPublicKeyInfo from the `spki` claim of
   Evidence(KEK) and computes the `rid` ({{recipient}}).
2. Produces Evidence(Key) ({{key-evidence}}), reporting Nonce_Key, when one
   is used, in its `nonce` claim ({{evidence-nonce}}).
3. Generates a random CEK and the random parameters of the content-encryption
   algorithm (for example, the AES-GCM `aes-nonce`).
4. Performs the KEM encapsulation with the KEK public key, derives the
   key-encryption key with the KDF using the DER-encoded
   `CMSORIforKEMOtherInfo` as info {{RFC9629}}, and wraps the CEK.
5. Encodes the Migrating Key as a DER `OneAsymmetricKey`.
6. Builds `authAttrs` ({{auth-attrs}}).
7. Computes the AAD from `authAttrs` ({{aad-computation}}) and encrypts the
   `OneAsymmetricKey` with the content-encryption algorithm.
8. Assembles the `AuthEnvelopedData` and the `ContentInfo`.

A Source CM MUST apply its own export policy during this process, for example
requiring authorization or dual control for the export of the key. This
policy is left to the vendor ({{vendor-aspects}}).

## Inspection by the Importing Operator {#inspection}

Without access to the KEK, a Verifier can perform the following checks. A
PACKeM message that passes them is *valid as far as can be determined without
decryption*. The Verifier:

1. Checks that the message conforms to {{format}}.
2. Verifies Evidence(Key) according to
   {{I-D.ietf-rats-pkix-key-attestation}} and checks that it chains to an
   accepted trust anchor of the Source CM's vendor.
3. If Nonce_Key is used, checks that the `nonce` claim of Evidence(Key)
   carries that value ({{evidence-nonce}}).
4. Checks that Evidence(Key) conforms to {{key-evidence}}.
5. Checks the expected source: Evidence(Key) describes the Migrating Key and
   the Source CM that the Importing Operator expects, as agreed with the
   Exporting Operator. The Importing Operator SHOULD compare the `spki` claim with the
   public key of the expected Migrating Key, and SHOULD compare platform claims
   that identify the Source CM, such as `hwserial`, with their expected
   values. How the expected values are communicated is out of scope of
   this specification. See {{substitution}}.
6. Checks any other details required by local policy, such as claims about
   compliance or permitted purposes.

## Ingestion by the Target CM {#ingestion}

Given the PACKeM message and UUID_KEK, the Target CM performs the following
steps as part of IngestPACKeM ({{ingest-packem}}):

1. Locates the KEK designated by UUID_KEK and checks that the `rid` matches it.
2. Decapsulates `kemct`, derives the key-encryption key, unwraps the CEK, and
   decrypts `encryptedContent` with the content-encryption algorithm, using
   the AAD computed from the received `authAttrs` ({{aad-computation}}). If
   authentication fails, the message MUST be rejected.
3. Parses the `OneAsymmetricKey`, obtains the corresponding public key, and
   compares its DER-encoded SubjectPublicKeyInfo with the `spki` claim of the
   Evidence(Key) key element. If they differ, the message MUST be rejected.
4. Derives the attributes of the new key from Evidence(Key) ({{derivation}}).
5. Creates the key from the decrypted value and the derived attributes, and
   assigns it an identifier, UUID_KeyT. That identifier is unique within the
   Target CM and assigned independently of UUID_KeyS. The Target CM SHOULD
   NOT use the `identifier` claim of Evidence(Key) as the identifier of the
   new key. It MAY record the claim as provenance information.

The Target CM MUST NOT create the key if any of these steps fail.

A Target CM MUST apply its own import policy during this process, for example
requiring authorization or a quorum of operators for the ingestion of a key.
The same applies to the creation of the KEK. This policy is left to the
vendor ({{vendor-aspects}}, {{authorization}}).

## Derivation of Key Attributes {#derivation}

The Target CM sets the usage attributes of the imported key from the
`purpose` claim of Evidence(Key). Each key capability maps to the PKCS #11
attribute of the same name {{PKCS11}}:

| Capability | PKCS #11 attribute |
|---|---|
| encrypt | CKA_ENCRYPT |
| decrypt | CKA_DECRYPT |
| wrap | CKA_WRAP |
| unwrap | CKA_UNWRAP |
| sign | CKA_SIGN |
| sign-recover | CKA_SIGN_RECOVER |
| verify | CKA_VERIFY |
| verify-recover | CKA_VERIFY_RECOVER |
| derive | CKA_DERIVE |
| decapsulate | CKA_DECAPSULATE |
| encapsulate | CKA_ENCAPSULATE |
{: #tab-derivation title="Derivation of usage attributes"}

A capability that is not listed in `purpose` MUST NOT be enabled on the
imported key. Furthermore:

* `CKA_LOCAL` is false, because the key was not generated on the Target CM;
* the protection of the imported key MUST NOT be less restrictive than
  reported in Evidence(Key): if `sensitive` is reported true, the imported key
  MUST be sensitive (`CKA_SENSITIVE` true), and if `extractable` is reported
  false, the imported key MUST NOT be extractable (`CKA_EXTRACTABLE` false).
  Values that are reported but less restrictive SHOULD be carried over. A
  Target CM MAY apply stricter values by local policy;
* if Evidence(Key) reports an `expiry` claim, the Target CM MUST carry it
  over to the imported key and MUST NOT record a later one. When the
  attribute that records it has a coarser granularity, such as `CKA_END_DATE`
  (a date) {{PKCS11}}, the value MUST be rounded down, so that the recorded
  expiry is not later than the reported one. This specification requires only
  that the expiry be carried over. Whether and how the Target CM enforces it,
  including whether it refuses to ingest a key with an expiry that has
  already passed, is left to the CM ({{vendor-aspects}}). Enforcing an expiry
  depends on the CM's clock, which can drift
  ({{Section 9.6 of I-D.ietf-rats-pkix-key-attestation}});
* other claims of Evidence(Key) can be mapped to attributes of the imported
  key in the same way.

Editor's note: how a key that can be migrated, but only under strict
conditions, should be described in Evidence(Key) is an open issue. The
existing PKCS #11-derived claims cannot distinguish such a key from a freely
exportable one.

Editor's note: the key purpose `ASSIGNED` must be supported by the PACKeM
protocol. At time of writing, the authors are not certain whether this
will be supported natively by {{I-D.ietf-rats-pkix-key-attestation}} or it will
become a PACKeM extension to the Evidence format.

# Algorithm Profiles {#algorithms}

Algorithm profiles foster interoperability between vendors and provide a
clear name for a set of algorithms.

Algorithm profiles other than the ones defined in this specification may be
developed. When designing a new algorithm profile, the selection of
algorithms should be conservative and favour higher security strengths.

An algorithm profile specifies every algorithm used in a PACKeM message and in
the Evidence exchanged by the parties:

* the algorithm associated with the generation of the KEK;
* the key encapsulation mechanism used with the KEK (which is the `kem` of `KEMRecipientInfo`);
* the key-derivation function (`kdf`) and the length of the key-encryption key
  (`kekLength`);
* the key-wrap algorithm (`wrap`);
* the content-encryption algorithm and its parameters, which MUST be an
  authenticated-encryption algorithm as required by {{RFC5083}};
* the signature algorithms that implementations MUST support for Evidence(Key)
  and Evidence(KEK).

A PACKeM message MUST use the algorithms of exactly one algorithm profile. The
profile is not identified by a field of the message: a recipient determines it
from the algorithm identifiers that the message carries, and rejects a
message that does not match a profile it supports. Which profiles the parties
use is a policy decision between them.

The Migrating Key is not part of the algorithm profile. It can be a sensitive key
of any algorithm with a `OneAsymmetricKey` encoding {{RFC5958}}.

The security strength of an algorithm profile is the lowest security strength,
in bits {{SP800-57}}, of its KEM, key-derivation function, key-wrap algorithm
and content-encryption algorithm. The security strength of the Migrating Key is
that of its algorithm and parameters; for ML-KEM and ML-DSA, the NIST security
categories 1, 3 and 5 correspond to 128, 192 and 256 bits. The protection of
the Migrating Key in transit MUST NOT be weaker than the key itself:

* A Source CM MUST NOT produce a PACKeM message with an algorithm profile of
  lower security strength than the Migrating Key.
* A Verifier MUST reject a PACKeM message with an algorithm profile of lower
  security strength than the key described by the `spki` claim of
  Evidence(Key). A Verifier that cannot determine the security strength of
  the Migrating Key's algorithm cannot perform this check and SHOULD report
  it.

Implementations MUST support the Minimal PACKeM Profile
({{minimal-profile}}).

## Minimal PACKeM Profile {#minimal-profile}

| Function | Algorithm | Reference |
|---|---|---|
| KEM (KEK) | ML-KEM-1024: `id-alg-ml-kem-1024`, parameters absent | {{FIPS203}}, {{RFC9935}} |
| KDF | HKDF-SHA512: `id-alg-hkdf-with-sha512`, parameters absent, used as specified in {{Section 2.2.1 of RFC9936}} | {{RFC8619}} |
| Key-encryption key length | 32 octets (`kekLength` 32) | {{RFC9936}} |
| Key wrap | AES-256 key wrap: `id-aes256-wrap`, parameters absent | {{RFC3394}}, {{RFC3565}} |
| Content encryption | AES-256-GCM: `id-aes256-GCM`, `GCMParameters` present with a 12-octet `aes-nonce` generated at random for each message and `aes-ICVlen` 16; 32-octet CEK | {{RFC5084}} |
| Evidence signature | ML-DSA-87 | {{FIPS204}}, {{RFC9881}} |
| Security strength | 256 bits: the profile can carry a Migrating Key of any security strength | {{SP800-57}} |
{: #tab-minimal-profile title="Minimal PACKeM Profile"}

The KEM, key-encryption key length and key wrap are the ones {{RFC9936}}
mandates for ML-KEM-1024. For the KDF, {{RFC9936}} requires support for
HKDF-SHA256 and allows other KDFs. This profile uses HKDF-SHA512, so that the
hash function matches the strength of ML-KEM-1024 and of the Evidence
signature, ML-DSA-87. A CMS implementation that supports only the KDF that
{{RFC9936}} mandates cannot process a message of this profile.

Editor's note: a future algorithm profile is expected to use composite ML-KEM
algorithms {{I-D.ietf-lamps-pq-composite-kem}}. Because `KEMRecipientInfo`
identifies the KEM by OID, this requires no change to the message structure.

# CM Functions {#cm-functions}

This section gives an overview of the two CM functions that produce and
consume a PACKeM message: GeneratePACKeM on the Source CM, and IngestPACKeM
on the Target CM. Both functions are outside the scope of this
specification, which defines the PACKeM message and the processing needed to
produce and consume it ({{processing}}). How the functions are offered and
invoked is left to the CM vendor. The same applies to the other functions of
the message flow ({{fig-flow}}): CreateKEK and RequestEvidence.

Whatever its interface, a Source CM produces PACKeM messages as specified in
{{generation}}, and a Target CM ingests them as specified in {{ingestion}}
and {{derivation}}.

## GeneratePACKeM {#generate-packem}

GeneratePACKeM is invoked by the Exporting Operator on the Source CM
(step 6 of {{fig-flow}}).

Inputs:
: UUID_KeyS, which designates the Migrating Key; Evidence(KEK); and Nonce_Key,
  when one is used ({{evidence-nonce}}).

Output:
: The PACKeM message.

Processing:
: The Source CM verifies Evidence(KEK) when the Exporting Operator has not
  done so ({{verify-kek}}), then generates the PACKeM message
  ({{generation}}).

## IngestPACKeM {#ingest-packem}

IngestPACKeM is invoked by the Importing Operator on the Target CM (step 8 of
{{fig-flow}}).

Inputs:
: The PACKeM message and UUID_KEK, which designates the KEK.

Output:
: UUID_KeyT, the identifier of the imported key.

Processing:
: The Target CM decrypts the Migrating Key, verifies its binding to
  Evidence(Key), derives the attributes of the new key from Evidence(Key) and
  creates the key ({{ingestion}}, {{derivation}}).

## Aspects Left to the Vendor {#vendor-aspects}

The functions GeneratePACKeM and IngestPACKeM have signatures similar to
those of the key wrapping and unwrapping functions found in many
cryptographic modules, such as `C_WrapKey` and `C_UnwrapKey` of {{PKCS11}}.
Unlike `C_UnwrapKey`, which takes the attributes of the new key from a
template supplied by the caller, IngestPACKeM derives them from
Evidence(Key) ({{derivation}}). The functions are purposefully not
specified by this document, so that vendors can innovate in the automation
that the functions provide.

For example, a Source CM configured with the trust anchors of the Target
CM vendors it accepts can verify Evidence(KEK) and apply its export policy
within GeneratePACKeM, without a manual verification by the Exporting
Operator. Such automation does not relax the processing required by
{{processing}}.

The following aspects of these functions are left to the CM vendor:

* the interface of each function: its parameters, their encodings and the
  reporting of errors;
* the authentication of the operators who invoke the functions, and their
  authorization, including the use of a quorum of operators (for example,
  M-of-N authorization) or of dual control ({{authorization}});
* the export policy of the Source CM and the import policy of the Target
  CM, for example which keys may be exported, and to which vendors or CMs
  they may be migrated;
* whether GeneratePACKeM verifies Evidence(KEK) ({{verify-kek}}), whether
  IngestPACKeM repeats the checks of {{inspection}}, and how the trust anchors
  used for these verifications are configured;
* the enforcement of the expiry carried over to an imported key
  ({{derivation}});
* the management of the KEK, for example its single use, retirement or
  destruction ({{kek-lifetime}}), and the detection of repeated ingestion of
  the same message or key ({{freshness}}).

# Security Considerations

## What the Authentication Tag Does and Does Not Prove

The authentication tag of the content-encryption algorithm is keyed by the CEK, which is chosen by the sender and
conveyed with a KEM that does not authenticate the sender. Anyone holding the
KEK public key can produce a well-formed PACKeM message. The tag proves only
that whoever produced the ciphertext also chose the `authAttrs`: an
intermediary cannot strip, replace or modify Evidence(Key) in an existing
message.

Proof of origin comes from the attestation key's signature on Evidence(Key).
Binding the decrypted key to that Evidence comes from the `spki` comparison
in step 3 of {{ingestion}}. Without that comparison, an attacker could combine
a genuine Evidence(Key), copied from another message, with a sensitive key of
its own choosing, encrypted to the KEK. The comparison is therefore
mandatory.

## Substitution of the PACKeM Message {#substitution}

A valid PACKeM message does not prove that it is the message the Importing
Operator expects. The KEK public key is not secret: it is carried in
Evidence(KEK). Anyone who obtains it and controls a genuine CM of a vendor
that the Importing Operator accepts can produce a fully valid PACKeM message,
carrying a key of their choosing, encrypted to the KEK, with Evidence(Key)
signed by that CM's attestation key. The binding checks of {{ingestion}} pass,
because the Evidence and the key are consistent with each other. If the
Importing Operator ingests such a message in place of the expected one, the
Target CM holds a key known to the attacker, and whatever it later protects
or signs is under the attacker's control.

The check of the expected source (step 5 of {{inspection}}) addresses this
threat: the Importing Operator compares the public key and the identity of the
Source CM reported in Evidence(Key) with the values agreed with the Exporting
Operator. Nonce values agreed between the operators ({{evidence-nonce}}) also
prevent the substitution of a message produced before the transaction.
Without either check, the Importing Operator cannot distinguish a legitimate
message from a substituted one.

## Attestation of the KEK {#kek-attestation}

The verification of Evidence(KEK) prevents an attacker on the channel between
the operators from substituting its own KEK and obtaining the Migrating Key.
It also lets the exporting side confirm that the key will be held by an
acceptable CM. An Exporting Operator that skips this verification loses both
properties.

A valid Evidence(KEK) proves that the KEK is held by a genuine CM of a trusted
vendor, not that this CM is the intended destination. An attacker able to
obtain an Evidence(KEK) from another genuine CM of the same vendor could
otherwise redirect the Migrating Key to it. The Exporting Operator therefore
needs to check that the Target CM is the correct one, typically from the
platform element of Evidence(KEK) ({{kek-evidence}}). The information needed
for this decision is left to policy.

The Exporting Operator SHOULD ensure that Evidence(KEK) reports the KEK as
bound to the Target CM, that is, with the `device-bound` claim of
{{I-D.ietf-rats-pkix-key-attestation}} set to true. This claim covers every
means by which the KEK could leave the Target CM, including vendor backup,
cloning, and migration to another device. The `extractable` claim set to false
would only cover the export mechanisms that it describes, which is why
{{kek-evidence}} does not require it. If the KEK can be moved to another CM,
whoever holds a copy of the KEK can decrypt the PACKeM message
({{kek-lifetime}}), and the Migrating Key can escape the Target CM.

## Assurance of Cryptographic Modules {#cm-assurance}

The assurance that PACKeM provides depends on the CMs involved. The
confidentiality of the Migrating Key rests on the protection of the KEK by the
Target CM ({{kek-lifetime}}) and, before export, on the protection of the key
by the Source CM. HSMs, smart cards, cloud key management services and
software modules offer very different protections against physical and
logical attacks, and their attestation keys and roots of trust differ
accordingly.

The meaning of some claims also depends on the CM. For example, `device-bound`
reports that the KEK is bound to the Target CM ({{kek-attestation}}). For a
software module, this binding is to a software instance and its storage,
rather than to hardware.

The Exporting Operator's policy for the verification of Evidence(KEK)
({{verify-kek}}) should therefore take the type of the Target CM into account,
for example through its platform claims and claims about compliance, and
accept only CMs that offer protection commensurate with the value of the
Migrating Key. The Importing Operator can apply the same reasoning to the
Source CM when appraising Evidence(Key) ({{inspection}}).

## The PACKeM Message Is Public; the KEK Protects the Migrating Key {#kek-lifetime}

Implementers and operators MUST assume that a PACKeM message is public
information. Once produced, it may be copied, stored and retained by any party
on the path between the Source CM and the Target CM, and the operators have
no means to recall it. The confidentiality of the Migrating Key rests entirely
on the KEK: **as long as the KEK exists, it is possible to recover the
Migrating Key from the PACKeM message.** This holds for whoever can use the
KEK, whether by ingesting the message into the Target CM or by any other
use of the KEK private key.

Consequently, Target CMs SHOULD destroy or retire an import KEK after use.
Destroying the KEK is the only way to end the exposure of keys migrated to it.
How and when a KEK is destroyed or retired, and how its use is limited, are
functions of the Target CM and its operator, left to the vendor
({{vendor-aspects}}). This specification defines no mechanism to request,
signal or verify them.

## Authorization and Quorum {#authorization}

The PACKeM message carries no authorization. Who may export a key, create an
import KEK, or ingest a PACKeM message is decided by the local policy of the
Source CM and the Target CM ({{generation}}, {{ingestion}}). This
specification does not define that policy, which is left to the vendor
({{vendor-aspects}}).

Without such a policy, a single operator can act alone at each step. On the
importing side, a single operator could create a KEK on a CM that is
genuine but faulty or inappropriately configured, have the key migrated to
it, and then exploit the imported key. The same operator could also ingest
the same message several times ({{freshness}}). Evidence(KEK) limits the
first risk only as far as the Exporting Operator's policy checks the identity
and the claims about compliance of the Target CM ({{verify-kek}}): a genuine
CM of an accepted vendor passes the verification even when it is not the
intended destination.

Deployments that need protection against a single malicious or mistaken
operator SHOULD require a quorum of operators (for example, M-of-N
authorization) for the export of a key on the Source CM, and for the
creation of an import KEK and the ingestion of a PACKeM message on the Target
CM. A CM that enforces a quorum does so outside the PACKeM message, which
neither reports nor proves it. How a quorum is configured and enforced is
left to the vendor ({{vendor-aspects}}).

## Freshness, Replay and KEK Reuse {#freshness}

A PACKeM message does not, by itself, prove that it was produced for the
current transaction. Freshness is established only if the Importing Operator
and the Exporting Operator agree to use nonces when exchanging Evidence
({{evidence-nonce}}). Without Nonce_Key, an old PACKeM message cannot be
distinguished from a new one.

Nothing in this specification prevents an Importing Operator from reusing a
KEK for multiple transactions. Evidence(KEK) does not reveal whether the KEK has
been used before or will be used again, and the Exporting Operator cannot
enforce single use. Consequences of KEK reuse include:

* A PACKeM message remains decryptable for as long as the KEK exists
  ({{kek-lifetime}}). If IngestPACKeM ({{ingest-packem}}) is called several
  times with the same KEK and PACKeM message, the Target CM creates several
  copies of the Migrating Key, possibly at different times. Each copy is a distinct key
  object with its own UUID_KeyT, so the copies cannot be recognized as
  duplicates by their identifiers. Only their key material and public key are
  the same.
* Messages from several Exporting Operators, or several messages from the
  same one, may all be encrypted to the same KEK. A compromise of that KEK
  exposes every key ever migrated to it, including keys in messages
  captured earlier.
* A nonce in Evidence(Key) proves freshness relative to the transaction for
  which it was agreed. It does not limit how many times, or how late, the
  Target CM ingests the message.

Parties concerned with these risks can agree, as a matter of policy, on exchanging
nonce values, on single-use or short-lived import KEKs, or on the
Target CM detecting repeated ingestion of the same message or key, for
example by comparing the public key of a new import with that of existing
keys. None of these measures is visible in, or enforced by, the PACKeM message
itself.

## Timestamps in Evidence {#timestamps}

The transaction element of Evidence(KEK) and of Evidence(Key) can carry a
`timestamp` claim: the time at which the Evidence was generated, according to
the internal clock of the CM that produced it. Such a timestamp cannot
guarantee the time of generation. Clocks have a natural tendency to drift, and
a CM is not always able to correct its clock, as discussed in
{{Section 9.6 of I-D.ietf-rats-pkix-key-attestation}}. As that document
recommends, a Verifier should not rely on the timestamp to establish the
freshness of Evidence. Nonces serve that purpose in PACKeM
({{evidence-nonce}}).

## Visibility of Evidence {#visibility}

Because the PACKeM message is public ({{kek-lifetime}}), so is Evidence(Key).
It discloses the public key, purposes and, when present, identifier of the
Migrating Key and the details of the Source CM. Placing Evidence(Key) inside
the encrypted content was rejected during the design of this specification,
because the Importing Operator needs to inspect it before ingestion. Parties
for whom this disclosure is not acceptable can use PACKeM but need to rely on a
confidential channel between operators or some other means of protecting the
information.

Evidence(KEK) is not encrypted either. It is exchanged between the operators
and discloses the KEK public key and the details of the Target CM, such as
its serial number and its claims about compliance. Disclosing the KEK public
key does not by itself endanger the Migrating Key, but it lets anyone produce
PACKeM messages encrypted to the KEK ({{substitution}}). The details of the
Target CM tell an observer where the Migrating Key will be held. The same
considerations apply: Evidence(KEK) should be assumed to be public, and
parties for whom this disclosure is not acceptable need to protect it by
other means.

## Algorithm Choices

All public-key algorithms used by the Minimal PACKeM Profile are post-quantum:
ML-KEM-1024 for key establishment and ML-DSA-87 for attestation. Verifiers MAY
accept other Evidence signature algorithms. Doing so lets an attacker who can
break those algorithms forge Evidence, with two different consequences:

* A forged Evidence(Key) lets the attacker misrepresent the origin and
  attributes of a key (see also {{substitution}}).
* A forged Evidence(KEK) is more serious. It lets the attacker present a KEK of
  its own as the KEK of a genuine Target CM. If the Exporting Operator
  accepts it, the Source CM encrypts the Migrating Key to the attacker, who
  can decrypt it. The confidentiality of the Migrating Key therefore depends
  on the weakest Evidence signature algorithm that the Verifier of
  Evidence(KEK) accepts ({{verify-kek}}).

An Exporting Operator SHOULD accept for Evidence(KEK) only signature
algorithms with a security strength at least that of the Migrating Key. Each
additional algorithm profile needs a similar analysis. Whatever the
algorithms, the confidentiality of the Migrating Key is no stronger than the
protection of the KEK by the Target CM ({{cm-assurance}}).

# Implementation Status

A Python reference implementation accompanies this document. It generates
Evidence(KEK), Evidence(Key) and PACKeM messages, produced the examples in
{{examples}}, and verifies and reports any PACKeM message. Its KEMRecipientInfo
processing was validated against the example in {{Appendix C of RFC9936}}, and
its Evidence verification against the examples of
{{I-D.ietf-rats-pkix-key-attestation}}.

Interoperability note: OpenSSL 3.5.5 decodes the `AuthEnvelopedData`
`authAttrs` field with tag `[2]` instead of the `[1]` specified by {{RFC5083}}.
It therefore cannot parse PACKeM messages, or any `AuthEnvelopedData` carrying
authenticated attributes.

Editor's note: This section is to be removed before publication.

--- back

# ASN.1 Module {#asn1-module}

This module imports the `ATTRIBUTE` class from {{RFC5912}} and the `Evidence`
type from {{I-D.ietf-rats-pkix-key-attestation}}. The module identifier of the
latter, like the other object identifiers of that document, is a placeholder
until IANA assigns it.

~~~ asn1
PACKeM-2026
  { iso(1) identified-organization(3) dod(6) internet(1)
    private(4) enterprise(1) pkic(64279) workgroups(2)
    cryptomodule(1) packem(1) mod(0) id-mod-packem-2026(1) }
  -- PKI Consortium (PEN 64279), Crypto Module WG arc

DEFINITIONS IMPLICIT TAGS ::=
BEGIN

EXPORTS ALL;

IMPORTS
  ATTRIBUTE
    FROM PKIX-CommonTypes-2009  -- [RFC5912]
      { iso(1) identified-organization(3) dod(6) internet(1)
        security(5) mechanisms(5) pkix(7) id-mod(0)
        id-mod-pkixCommon-02(57) }

  Evidence
    FROM PKIX-Evidence-2025  -- [I-D.ietf-rats-pkix-key-attestation]
      { iso(1) identified-organization(3) dod(6) internet(1)
        security(5) mechanisms(5) pkix(7) id-mod(0)
        id-mod-pkix-evidence-2025(999) } ;  -- TBDMOD1 placeholder

id-packem OBJECT IDENTIFIER ::=
  { iso(1) identified-organization(3) dod(6) internet(1)
    private(4) enterprise(1) pkic(64279) workgroups(2)
    cryptomodule(1) packem(1) }

id-packem-mod   OBJECT IDENTIFIER ::= { id-packem 0 }
id-packem-ct    OBJECT IDENTIFIER ::= { id-packem 1 }  -- reserved
id-packem-aa    OBJECT IDENTIFIER ::= { id-packem 2 }
id-packem-claim OBJECT IDENTIFIER ::= { id-packem 3 }  -- reserved
id-packem-alg   OBJECT IDENTIFIER ::= { id-packem 4 }  -- reserved

-- Attribute carrying Evidence(Key) in AuthEnvelopedData.authAttrs

id-aa-packem-evidence OBJECT IDENTIFIER ::= { id-packem-aa 1 }

aa-packemEvidence ATTRIBUTE ::= {
    TYPE Evidence
    COUNTS MAX 1
    IDENTIFIED BY id-aa-packem-evidence }

END
~~~

# Examples {#examples}

The examples in this appendix were generated by the reference implementation
(`packem examples`) and follow {{fig-flow}}. **All private keys in this appendix
are published test keys and MUST NOT be used for any other purpose.** Keys are
derived from fixed seeds. Signatures, encapsulations, nonces and dates differ
each time the examples are regenerated.

The source and target vendors each operate a root CA and a device CA (ML-DSA-87).
Each CM's attestation key certificate is issued by its vendor's device CA.

## Source Vendor Root CA

~~~
{::include examples/source-root-ca.crt}
~~~

## Target Vendor Root CA

~~~
{::include examples/target-root-ca.crt}
~~~

## Evidence(KEK)

Produced by the Target CM for the ML-KEM-1024 KEK with UUID_KEK
6f1d2c3b-8a47-4e0f-9b3e-2d5c7a9e1f04:

~~~
{::include examples/kek-evidence.pem}
~~~

Pretty-print:

~~~
{::include-fold examples/kek-evidence.txt}
~~~

## KEK Private Key

Provided so that the PACKeM example can be decrypted:

~~~
{::include examples/kek.key}
~~~

## Migrating Key

The Migrating Key, an ML-DSA-44 private key:

~~~
{::include examples/migrating-key.key}
~~~

## PACKeM Message

~~~
{::include examples/packem.pem}
~~~

Pretty-print:

~~~
{::include-fold examples/packem.txt}
~~~

## Verification Report: Importing Operator (without the KEK)

~~~
{::include-fold examples/packem-report-importing-operator.txt}
~~~

## Verification Report: Target CM (with the KEK)

~~~
{::include-fold examples/packem-report-target-cm.txt}
~~~

# Acknowledgements
{:numbered="false"}

This work was undertaken within the Crypto Module Working Group (CM WG) of
the PKI Consortium {{PKIC}}. The authors thank the members of the working
group for their feedback on this specification.

Tools based on Artificial Intelligence (AI), including Large Language
Models (LLMs), were used to draft and edit text, to review the
specification, and to develop the reference implementation that produced
the examples in {{examples}}. The authors made the design decisions and
reviewed all of the content, and made every effort to ensure its accuracy.