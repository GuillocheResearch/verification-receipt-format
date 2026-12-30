# Guilloché Research Corporation Format Specification v0

Steward: Guilloché Research Corporation.
License: Apache License, Version 2.0 (full text in `LICENSE`).
Pinned Public Declaration Schema Commit: `de671fb7d37a0aff6b5c247635004bf6b41facec`.
Pinned Public Declaration Schema Version: `0.3.0`.
Pinned Public Declaration Schema SHA256: `7abafb0f17069c25e3576fc80aba148976a4f061f21af1f0a91d973cc81653ba`.

## 1. Scope, Institutional Separation, and Non-Audit Perimeter

This repository publishes the company certificate schema, controlled methods vocabulary, detached
declaration reference schema, post-commit sampling procedure, seal-binding digest rule, metric
definitions with equations, deterministic `veil-mark` v1 guilloche SVG engraving specification,
conformance fixtures, reference vectors with binary test fixtures, and an offline verification script.

1. Company Format Only: `schemas/certificate.schema.json` defines the company certificate format
   issued by Guilloché Research Corporation. It stands apart from the public TDLS-AI standard and
   is optional for meeting any TDLS-AI tier line.
2. No Scoring Preference: A document issued under this format receives equal treatment under
   TDLS-AI relative to any other attester or issuer.
3. Schema Boundary: Zero field names, enumerations, or identifier formats from
   `schemas/certificate.schema.json` are added to the public TDLS-AI standard. Public declarations
   are referenced strictly by cryptographic hash through
   `schemas/declaration-reference/declaration-reference-v1.schema.json`, pinned to public commit
   `de671fb7d37a0aff6b5c247635004bf6b41facec` (schema version `0.3.0`, SHA256
   `7abafb0f17069c25e3576fc80aba148976a4f061f21af1f0a91d973cc81653ba`).
4. Non-Audit Perimeter: Human auditing services and legal, Certified Public Accountant, or credit
   rating opinions are excluded globally (`human_audit_services = EXCLUDED_GLOBALLY`). Reported
   figures state measured quantities under declared parameters and make no claim that any subject
   is safe, anonymous, or free of residual risk.

## 2. Certificate Schema and Controlled Methods Vocabulary

`schemas/certificate.schema.json` conforms to JSON Schema Draft 2020-12 (`schema_version`: `certificate/v1`).

1. Wire-Compatibility Contract (`certificate/v1`): The JSON Schema constant `issuer` remains fixed
   at `Independent Attestation Company` as the immutable `certificate/v1` wire discriminant
   representing the Guilloché Research Corporation Sealer domain. Every certificate issued under
   this format requires an autonomous corporate FIPS 140-3 Level 3 hardware security module signer
   (`Guilloché Research Corporation Corporate KMS HSM (FIPS 140-3 Level 3)`), `affiliation_label`
   fixed to `unaffiliated`, `tenet7_printed` fixed to `true`, verbatim `results_statement`, and a
   common-ownership disclosure naming Guilloché Research Corporation and its affiliated operating domains.
2. Differential Privacy Release Bounds (`dp_release`): Certificates releasing metrics over protected
   human records require `mechanism_version = dp-tail-clipped-v2`, fixed public bounds `[clip_lo, clip_hi]`,
   non-empty `release_label`, positive `n`, and cumulative `epsilon_sum <= 4.0`.
3. Controlled Methods Vocabulary (`methods.metrics[].name`): All 13 schema enum tokens map as follows:

| Schema Enum Token | v0 Reference Vector Suite | v0 Status |
| :--- | :--- | :--- |
| `merkle_tree_hash` | `vectors/merkle-rfc6962.vectors.json` | Published in v0 |
| `hmac_sha256_blinding` | `vectors/hmac-blinding.vectors.json` | Published in v0 |
| `post_commit_sampling` | `vectors/post-commit-sampling.vectors.json` | Published in v0 |
| `iou_and_docleak_crit` | `vectors/iou-docleak-v4.vectors.json` | Published in v0 |
| `hidden_bytes` | `vectors/hidden-bytes-v2.vectors.json`, `document-carriers-v1`, `drawn-rectangles-v1` | Published in v0 |
| `box_width_bucketing` | `vectors/box-width-bucketing.vectors.json` | Published in v0 |
| `membership_inference_roc` | `vectors/membership-inference-roc.vectors.json` | Published in v0 |
| `dp_tail_clipped_release` | `vectors/dp-tail-clipped-release-v2.vectors.json` | Published in v0 |
| `ece_equal_mass` | `vectors/ece-calibration.vectors.json` | Published in v0 |
| `annotator_agreement` | `vectors/annotator-agreement.vectors.json` | Published in v0 |
| `k_anonymity_and_composition` | `vectors/k-anonymity-composition.vectors.json` | Published in v0 |
| `rs_and_tardos_parameters` | Reserved enum slot (vectors deferred past v0) | Deferred |
| `oprf_ristretto255_sha512` | Reserved enum slot (vectors deferred past v0) | Deferred |

Three additional diagnostic paper-metric suites (`vectors/priveval-17-v1.vectors.json`,
`vectors/remia-v1.vectors.json`, and `vectors/filteraudit-v1.vectors.json`) plus the deterministic
`vectors/veil-mark-v1.vectors.json` engraving specification accompany v0 (17 suites total).

## 3. Detached Declaration Reference (`declaration-reference/v1`)

`schemas/declaration-reference/declaration-reference-v1.schema.json` records a public declaration
strictly by lowercase 64-character SHA256 digest (`declaration_sha256`), fetch metadata, and the
exact pinned public schema triple (`public_schema_commit`, `public_schema_version`, `public_schema_sha256`).
`schemas/declaration-reference/pin-cases.json` defines 8 deterministic boundary cases proving that
only the exact pinned commit, version, and SHA256 digest are accepted.

## 4. Post-Commit Anti-Grind Sampling Procedure (`post_commit_sampling`)

Vector file: `vectors/post-commit-sampling.vectors.json`.

1. Order of Events: (1) Seller commits `commitment_root` (RFC 6962 Merkle root of shard digests); 
   (2) Buyer commits `SHA-256(buyer_nonce)` prior to timestamping; (3) RFC 3161 timestamp token is
   obtained over `commitment_root` and `tsa_token_hash` is logged append-only; (4) Attested
   randomness is generated and recorded; (5) Buyer reveals `buyer_nonce`; (6) Seed is derived;
   (7) Sample indices are drawn without replacement.
2. Seed Equation: `seed = HMAC-SHA256(key = SHA-256(tst_info_der), msg = 'veil-sample-v1' || 0x00 || buyer_nonce || 0x00 || attested_randomness || 0x00 || commitment_root)`.
   Keying on signed `TSTInfo` DER (`RFC 3161` section 2.4.2) ensures invariance across unsigned
   ASN.1 container re-encoding.
3. Rejection Sampler: For `i = 0, 1, 2, ...`, compute `r_i` as the first 8 bytes of
   `HMAC-SHA256(seed, 'idx' || u64_be(i))` read as big-endian `u64`; reject when
   `r_i >= 2^64 - (2^64 mod n)`; take `index = r_i mod n` and skip previously drawn indices.

## 5. Detached Seal Binding (`imprint_hash`)

Every artifact sealed by an RFC 3161 timestamp token or PAdES signature computes its detached
`imprint_hash` as `SHA-256(sealing_bytes)`, where `sealing_bytes` is the canonical JSON serialization
of the artifact with all seal-output fields (`tsa_token_hash`, `timestamp_token_hash`, `signature`)
removed. Any verifier removes those identical fields from the sealed document to recompute `imprint_hash`.

## 6. Digital Redaction Metrics and ISO/IEC 27038:2014 Clause 9 Test Scope

### 6.1 `hidden_bytes` v2 Definition

Vector file: `vectors/hidden-bytes-v2.vectors.json` (50 rows across 47 PDF fixtures plus `vectors/standard-14/`).

For a PDF redaction box `(x0, y0, x1, y1)` on a page, `hidden_bytes(box)` equals the sum of stored
PDF string bytes counted across clauses `(a)`, `(b)`, `(c)`, and `(e)` over every revision `(d)`:

1. Clause `(a)` (Content Streams & Form XObjects): Text-showing operators (`Tj`, `TJ`, `'`, `"`)
   whose transformed glyph bounding box meets `box` (closed-interval intersection in IEEE-754 double
   precision with zero tolerance), plus `/ActualText` replacement text strings counted by presence
   across reachable content, Form XObjects, annotation normal appearances (`/AP /N`), and soft-mask
   transparency groups (`/SMask /G`). Glyphs with uncomputable width, glyphs shown after `q`/`Q`
   inside a `BT..ET` text object, and fonts lacking Ascent/Descent mark affected bytes unresolved.
2. Clause `(b)` (Annotations): `/Contents` of annotations whose `/Rect` intersects `box`.
3. Clause `(c)` (Form Fields): `/V` values of form fields whose widget `/Rect` intersects `box`.
4. Clause `(d)` (Incremental Updates): All revisions reachable through `/Prev` and linearized chains.
5. Clause `(e)` (XMP Metadata): XMP metadata strings containing any byte sequence equal to a text
   run found inside `box` in any revision.
6. Reported Counts & Pass Rule: Per box, report `hidden_bytes(box)`, `blank_bytes`, `centred_bytes`
   (glyph mid-point `(w0/1000 * Tfs * Th / 2, 0.25 * Tfs + Trise)` inside `box`), and
   `unresolved_bytes`. Pass condition: `hidden_bytes(box) == 0` and `unresolved_bytes == 0`.
7. Companion Suites: `vectors/document-carriers-v1.vectors.json` counts `/Info`, XMP, bookmarks,
   embedded files, unreached objects, thumbnails, and page-piece dictionaries by presence without
   judging contents; `vectors/drawn-rectangles-v1.vectors.json` enumerates painted rectangles in
   paint order with filled/opaque/parallel marks and counts images painted underneath; 
   `vectors/iou-docleak-v4.vectors.json` defines `IoU = inter / (area_a + area_b - inter)` with
   greedy one-to-one matching at `IoU >= 0.75` and `VEIL-v1` hidden-text page/corpus scoring;
   `vectors/box-width-bucketing.vectors.json` defines `final_width = ceil(w / q) * q + pad`
   (default quantum `q = 36` points, deterministic `pad = u64_be(HMAC-SHA256(page_seed, 'pad' || u64_be(box_index))[0..8]) mod q`
   where `page_seed = HMAC-SHA256(document_seed, u64_be(page_index))`).

### 6.2 Digital Redaction Test Scope Table (ISO/IEC 27038:2014 Clause 9)

Against ISO/IEC 27038:2014 clause 9, by test:

| Clause 9 Test | Scope Statement |
| :--- | :--- |
| Row 1 | Test 1 (metadata) is not performed: the document information dictionary, XMP packets, bookmarks, embedded files and objects no page reaches are counted by presence, entries and bytes, the pages that carry a thumbnail or a page-piece dictionary are counted, and what they hold is not read or judged |
| Row 2 | Test 2 (print) is not performed, and shown text counts whatever its visibility |
| Row 3 | Test 3 (copy and paste) is not performed on a measured file: the hidden-byte count stands in for it, and that count is held against pdf.js 4.10.38 and poppler 24.02.0 on the tool's own corpus |
| Row 4 | Test 4 (OCR) is not performed: no pixel is inspected, and a picture painted under a drawn rectangle is counted, unread |
| Row 5 | Test 5 (text to speech) is not performed: of the text it would read, the count takes replacement text alone |

The count speaks to the BASIC level of clause 6.6.2 alone: what the length, place or spacing of a mark reveals is not measured. Text drawn as outlines is unread. No conformity with that standard is claimed.

### 6.3 Stated Limits of `hidden_bytes` v2 (`out_of_sight`)

1. Glyph outlines: the rule uses the metrics a font declares, and for a standard 14 name the envelope of a_standard_14, with the floor of a_vertical_side, and the font program stays unread. A font program that draws its letters away from the place its metrics declare is outside what the rule can see, and so is a font built so that its space draws a letter, used alone in a box.
2. Type3 fonts, vertical writing, CMaps other than Identity-H and /Differences on a standard 14 font stay unresolved, and unresolved is never a pass.
3. Clause (e) keeps whole operators as its text runs: for a line shown by one operator, an XMP copy of the secret alone is not matched (fixture v2-21).
4. Text that is clipped away or drawn off the page still counts.
5. Under hidden_bytes(box), a glyph that shares an edge with an exact box is decided by the last digit of the arithmetic; fixtures v2-17, v2-18 and v2-42 fix the three cases that are exact.
6. Replacement text counts for every box of its page whatever its place (a_replacement_text), so a page that carries harmless replacement text, which tagged files use for ligatures and hyphens, does not pass; how often real pages carry it is not measured. Other accessibility text is unread: the structure tree with its /ActualText, /Alt and /E entries, /Alt and /E in property lists, and a form field's /TU (of what ISO/IEC 27038:2014 clause 9, Test 5, would read, the count takes replacement text alone).
7. Text shown after a q or a Q inside a text object, and a code that /Widths leaves out with no /MissingWidth declared, read unresolved (a_text_object, a_widths), which is never a pass; how often real pages carry either is not measured.
8. Document properties and metadata are not read by this count (ISO/IEC 27038:2014 clauses 5.1 and 8; clause 9, Test 1): the document information dictionary, bookmarks, embedded files and page-piece dictionaries. Clause (e) reads XMP against a text run still found inside a box, so an XMP copy of text that is gone from the page is not counted, and clause (e) alone never turns a pass into a fail. Since 2026-11-17 document_carriers v1 (document-carriers-v1.vectors.json) counts the document information dictionary, XMP packets, bookmarks and embedded files by presence, entries and bytes, and the pages that carry a page-piece dictionary; that count judges nothing and enters no score and no pass condition.
9. Images are unread (ISO/IEC 27038:2014 clauses 6.3, 6.5.3 and 8; Annex A): image XObjects, inline images and thumbnails. A picture of the text left under a drawn rectangle reads zero and no pixel is inspected, so a scanned page with no text layer whose image is left whole under a drawn rectangle reads as a pass. Since 2026-11-17 drawn_rectangles v1 counts the pictures painted under each drawn rectangle, and document_carriers v1 the pages that carry a thumbnail, by presence; neither reads a pixel or judges what a picture shows.
10. Text drawn as vector outlines is unread (ISO/IEC 27038:2014 Annex A, item 4): path operators carry no bytes of text.
11. Objects that no revision's page reaches are not read by this count (ISO/IEC 27038:2014 clause 8, recovery by any software tool). Clause (d) reads the revisions of the /Prev chain and of a linearized file's entry chain, and nothing else in the file. Since 2026-11-17 document_carriers v1 counts such objects by presence, as leftovers and as document-level objects, with their streams' stored bytes; that count judges nothing.
12. No page is rendered, printed or read by OCR (ISO/IEC 27038:2014 clause 9, Tests 2 and 4). Shown text counts whatever its visibility, text in an optional content group that is off on screen included; what a printer or an OCR engine would recover from pixels is not measured.
13. What the length, place or spacing of a redaction mark reveals about the removed text is not measured (ISO/IEC 27038:2014 clause 6.6; its ENHANCED level, 6.6.3).
14. The executed readers, pdf.js 4.10.38 and poppler 24.02.0, are run on the unit's corpus and are not run on a measured file (ISO/IEC 27038:2014 clause 9, Test 3): on a measured file the count stands in for them.
15. A show operator after ET, in a text object that held a q and a Q before its ET (BT ... Td q ... Td Q ET, then Tj): pdf.js 4.10.38 shows the string with the text matrix the text object left, poppler 24.02.0 places it elsewhere, and the count reads the operator as poppler does, since a_text_object ends at ET.
16. A Form XObject painted inside a text object, with no text object of its own in the form: pdf.js 4.10.38 carries the page's text matrix into the form and shows the form's string where the page's text stands, while poppler 24.02.0 and the count start it at the origin; no clause says which text matrix a form starts with.

## 7. Cryptographic, Calibration, Statistical, and Diagnostic Metric Equations

1. `merkle_tree_hash` (`vectors/merkle-rfc6962.vectors.json`): RFC 6962 section 2.1 SHA256 Merkle
   Tree Hash with `MTH({}) = SHA256()`, `MTH({d}) = SHA256(0x00 || d)`, and
   `MTH(D[0:n]) = SHA256(0x01 || MTH(D[0:k]) || MTH(D[k:n]))` where `k` is the largest power of two `< n`.
2. `hmac_sha256_blinding` (`vectors/hmac-blinding.vectors.json`): RFC 2104 / RFC 4231 HMAC-SHA256
   with `blinded_match = HMAC-SHA256(K_release, hash_32_bytes)` and `K_commit = SHA256(K_release)`
   where ephemeral `K_release` resides strictly in RAM with zero cleartext retention.
3. `membership_inference_roc` (`vectors/membership-inference-roc.vectors.json`): Exact Mann-Whitney
   `AUC` (`0.5` tie weight) and exact uninterpolated step-function `TPR` at fixed `FPR` bounds (`0.01`, `0.001`).
4. `dp_tail_clipped_release` v2 (`vectors/dp-tail-clipped-release-v2.vectors.json`): Fixed public
   bounds `[clip_lo, clip_hi]`, substitute-one `L1` sensitivity `Delta = (clip_hi - clip_lo) / n`,
   scale `b = Delta / epsilon`, exact permutation-invariant summation, midpoint Laplace draw
   `u = ((raw_u64 >> 11) + 0.5) / 2^53`, `noise = -b * copysign(1.0, u - 0.5) * ln(1 - 2 * |u - 0.5|)`,
   6-decimal ties-to-even rounding serialized in shortest round-trip IEEE-754 JSON form, per-member
   Mann-Whitney vector `z_i` for `AUC`, nonmember-only threshold `t_star` for `TPR at FPR`, and
   cumulative certificate ceiling `epsilon_sum <= 4.0`.
5. `ece_equal_mass` (`vectors/ece-calibration.vectors.json`): Sort ascending by confidence (ties by
   original index), partition into `B` equal-mass bins (`B = 10` standard), and compute
   `ECE = sum_b (n_b / n) * |accuracy_b - mean_confidence_b|` (ceiling `<= 0.05`).
6. `annotator_agreement` (`vectors/annotator-agreement.vectors.json`): Cohen kappa
   `(p_o - p_e) / (1 - p_e)` and Fleiss kappa `(mean(P_i) - sum_j p_j^2) / (1 - sum_j p_j^2)`.
7. `k_anonymity_and_composition` (`vectors/k-anonymity-composition.vectors.json`): Minimum
   quasi-identifier equivalence-class size `k`, unique-record fraction, and post-join `k >= 5`
   composition check under rotated study salts.
8. Diagnostic Synthetic-Data Paper Suites (`priveval-17-v1`, `remia-v1`, `filteraudit-v1`):
   Deterministic implementations of arXiv:2507.11324v2 (17 metrics), arXiv:2605.14686v1 (ReMIA), and
   arXiv:2510.01793v1 (FilterAudit) using permutation-invariant `SignedExactSum`, `(distance.total_cmp, index)`
   tie-breaking, and `O(1)` row-streamed distance memory. Per arXiv:2601.22434v2, these suites are
   diagnostic empirical metrics lacking formal worst-case bounds and must never be released raw on
   certificates over protected human records without `dp-tail-clipped-v2`.

## 8. Deterministic `veil-mark` v1 Guilloche SVG Generator Specification

Vector file: `vectors/veil-mark-v1.vectors.json` (3 reference SVGs under `vectors/fixtures/veil-mark/`).

1. Input & Output: Takes a 32-byte `imprint_hash` (`b0..b31`, 64 lowercase hex digits `n0..n63`) and
   emits one deterministic UTF-8 vector SVG (`40mm x 40mm`, `viewBox="-20000 -20000 40000 40000"`,
   one unit = one micrometer). Conformance requires exact SHA256 match against the reference SVGs.
2. Whole-Number Arithmetic: Zero floating-point operations. Internal lengths are integer nanometers
   converted to micrometers via half-up rounding `rdiv(a, b)`. Angles use `U = 2^24` units per turn.
   Sine values use linear interpolation over the 1025-entry quarter-turn integer table embedded in
   `vectors/veil-mark-v1.vectors.json` (`sine_table_quarter_turn`, `TWO_PI_S = 6746518852`,
   `table_sha256 = c5ec2cd4ce5e5006e4d492c94876ffda90d7a7f207cf07c6a4375822b25be2e2`).
3. Geometry & Microprint Search Rule: Eight hash-parameterized layers (braided rope, waved sunburst,
   seven concentric rules, moire lattice, inner and rim straight-run 8-character Courier Bold
   microprint rings, woven star, ruled ground, and rosette heart) emitted in canonical fill, stroke,
   and text order.

## 9. Offline Verification, Release Inventory, and Third-Party Data Notices

This release ships 17 verified reference-vector suites, 109 referenced PDF,
SVG, and Standard 14 font data assets, Draft 2020-12 JSON schemas, positive and negative conformance
fixtures, `conformance-index.json`, `MANIFEST.sha256`, its RFC 3161 timestamp query and response
(`MANIFEST.sha256.tsq`, `MANIFEST.sha256.tsr`), and zero-dependency offline verifier `verify.py`.

1. Run full offline conformance and digest verification:
   `python3 verify.py` (add `--json` for machine-readable CI output).
2. Verify deterministic file inventory digests:
   `sha256sum -c MANIFEST.sha256`
3. Verify DigiCert RFC 3161 cryptographic timestamp token against `MANIFEST.sha256`:
   `openssl ts -verify -in MANIFEST.sha256.tsr -data MANIFEST.sha256 -CAfile /etc/ssl/certs/ca-certificates.crt`
4. Third-Party Font Metric Notices: `vectors/standard-14/` carries `ADOBE-AFM-NOTICE.txt` (containing
   Adobe's unmodified Core 14 AFM notice paragraph, SPDX `APAFML`), unmodified `LICENSE_LIBERATION`
   (SIL Open Font License 1.1), and unmodified `LICENSE_FOXIT` (BSD-style PDFium/Foxit notice) alongside
   the Standard 14 metric and envelope tables.
