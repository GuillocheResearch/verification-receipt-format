# Guilloché Research Corporation Format Specification v0

Permissively licensed (`Apache-2.0`) company format specification, JSON Schema Draft 2020-12
definitions, conformance fixtures, deterministic reference vectors, binary test fixtures, and
zero-dependency offline verification harness published by Guilloché Research Corporation.

## Quick Offline Verification (Under 5 Seconds)

1. Verify all file SHA256 digests, JSON conformance fixtures, declaration-reference pin cases,
   vector asset integrity, and the RFC 3161 timestamp token offline:

```bash
python3 verify.py
```

2. Machine-readable JSON output for automated CI pipelines:

```bash
python3 verify.py --json
```

3. Independent OpenSSL RFC 3161 timestamp verification:

```bash
sha256sum -c MANIFEST.sha256 && openssl ts -verify -in MANIFEST.sha256.tsr -data MANIFEST.sha256 -CAfile /etc/ssl/certs/ca-certificates.crt
```

## Repository Contents

1. `SPECIFICATION-v0.md`: Full normative format specification, methods vocabulary, equations,
   post-commit sampling procedure, `veil-mark` v1 specification, ISO/IEC 27038:2014 Clause 9
   five-row test scope table, stated `out_of_sight` limits, and institutional separation rules.
2. `schemas/`: `certificate.schema.json`, `declaration-reference/declaration-reference-v1.schema.json`,
   pinned public schema boundary cases (`de671fb7d37a0aff6b5c247635004bf6b41facec`, version `0.3.0`),
   and positive/negative conformance fixtures.
3. `vectors/`: 17 deterministic reference-vector suites, referenced PDF and SVG fixtures,
   and `standard-14/` font tables with unmodified third-party notices.
4. `MANIFEST.sha256`, `MANIFEST.sha256.tsq`, `MANIFEST.sha256.tsr`: Deterministic inventory and
   RFC 3161 cryptographic timestamp seal.
5. `LICENSE`: Full Apache License, Version 2.0 text (`Copyright 2026 Guilloché Research Corporation.`).
6. `CITATION.cff`: Machine-readable institutional citation metadata.
