# PACKeM

Platform-Agnostic Cryptographic Key Migration. **The primary goal is the format specification,
`docs/packem/packem-spec.md`.** A PACKeM message is an AuthEnvelopedData (RFC 5083) carrying a
sensitive key, in this version a private key (RFC 9939 `id-ct-privateKeyInfo`), encrypted to an attested ML-KEM KEK of the target
cryptographic module (CM; for example an HSM). Evidence(Key) (draft-ietf-rats-pkix-key-attestation) is a visible, AEAD-bound `authAttrs`
attribute. The usage context is the user's diagram, `docs/packem/packem_overview.txt`.

The Python code is the reference implementation. It generates the spec's sample data and
verifies and reports any valid PACKeM message.

- **Read `docs/PLAN.md` first.** It holds the design decisions, spec summaries, decision log,
  environment pitfalls and next steps. Keep it up to date: record decisions with dates and close
  open questions as they get settled.
- Reference specs are in `docs/specs/`. Test vectors from the specs are in `tests/vectors/`.
- Keep all work for this effort inside this directory.
- Python, src layout (`src/packem/`).
  - Setup: `python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"`
  - Tests: `.venv/bin/python -m pytest`
  - CLI: `.venv/bin/packem --help`
  - Regenerate the spec examples: `.venv/bin/packem examples docs/packem/examples --spec docs/packem/packem-spec.md`
    (the spec embeds them with kramdown-rfc `{::include examples/NAME}` lines, so the spec itself does not change;
    `--spec` only checks that every included file exists). Render the spec from `docs/packem/`.
- Keep the spec, the verifier's format rules (`artifact.check_packem_framing`, `profile.examine`) and
  the tests consistent. A MUST in the spec must be enforced by the verifier.
- All OIDs live in `src/packem/oids.py`. New PACKeM OIDs come from `id-packem`
  `1.3.6.1.4.1.64279.2.1.1`, under the CM WG arc `1.3.6.1.4.1.64279.2.1` assigned by the PKI Consortium
  (PEN 64279). Record each allocation in `docs/PLAN.md` §3.1.
- asn1crypto pitfalls (see PLAN §8):
  - no EXPLICIT tags on `core.Any`;
  - use `asn1.inner_der()` for tagged children;
  - use `asn1.present()`, never `.native`, for OPTIONAL fields;
  - asn1crypto key classes can't handle PQC keys.
