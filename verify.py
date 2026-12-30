#!/usr/bin/env python3
"""Zero-dependency offline conformance and RFC 3161 verifier for Guilloché Research Corporation Format Specification v0.

Uses Python 3 standard library only (plus optional jsonschema and openssl if installed on PATH).
Performs zero network calls. Exit code 0 on complete pass; non-zero on any mismatch.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import shutil
import subprocess
import sys
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parent


def check_manifest() -> tuple[bool, dict[str, Any]]:
    mpath = ROOT / "MANIFEST.sha256"
    if not mpath.is_file():
        return False, {"error": "MANIFEST.sha256 missing"}
    lines = [l for l in mpath.read_text(encoding="utf-8").splitlines() if l.strip()]
    if not lines:
        return False, {"error": "MANIFEST.sha256 empty"}
    mismatches: list[str] = []
    listed: set[str] = set()
    for line in lines:
        expected_hex, rel = line.split("  ", 1)
        listed.add(rel)
        fp = ROOT / rel
        if not fp.is_file():
            mismatches.append(f"missing:{rel}")
            continue
        actual = hashlib.sha256(fp.read_bytes()).hexdigest()
        if actual != expected_hex:
            mismatches.append(f"sha256_mismatch:{rel}")
    excluded = {"MANIFEST.sha256", "MANIFEST.sha256.tsq", "MANIFEST.sha256.tsr"}
    for fp in sorted(p for p in ROOT.rglob("*") if p.is_file()):
        rel = fp.relative_to(ROOT).as_posix()
        if rel.startswith(".git/") or rel in excluded:
            continue
        if rel not in listed:
            mismatches.append(f"unlisted_file:{rel}")
    return len(mismatches) == 0, {
        "files_checked": len(lines),
        "manifest_sha256": hashlib.sha256(mpath.read_bytes()).hexdigest(),
        "mismatches": mismatches,
    }


def check_vector_assets() -> tuple[bool, dict[str, Any]]:
    vec_dir = ROOT / "vectors"
    missing: list[str] = []
    checked = 0
    for vp in sorted(vec_dir.glob("*.vectors.json")):
        data = json.loads(vp.read_text(encoding="utf-8"))
        for row in data.get("fixtures", []):
            if isinstance(row, dict) and "file" in row:
                checked += 1
                if not (vec_dir / row["file"]).is_file():
                    missing.append(row["file"])
        for row in data.get("vectors", []):
            if isinstance(row, dict) and "svg" in row:
                checked += 1
                sp = vec_dir / row["svg"]
                if not sp.is_file():
                    missing.append(row["svg"])
                else:
                    raw = sp.read_bytes()
                    if "svg_bytes" in row and len(raw) != int(row["svg_bytes"]):
                        missing.append(f"size_mismatch:{row['svg']}")
                    if "svg_sha256" in row and hashlib.sha256(raw).hexdigest() != row["svg_sha256"]:
                        missing.append(f"sha_mismatch:{row['svg']}")
    for req in (
        "standard-14/standard-14-metrics.json",
        "standard-14/standard-14-envelope.json",
        "standard-14/ADOBE-AFM-NOTICE.txt",
        "standard-14/LICENSE_LIBERATION",
        "standard-14/LICENSE_FOXIT",
    ):
        checked += 1
        if not (vec_dir / req).is_file():
            missing.append(req)
    return len(missing) == 0, {"assets_checked": checked, "errors": missing}


def check_pin_cases() -> tuple[bool, dict[str, Any]]:
    pc = json.loads((ROOT / "schemas" / "declaration-reference" / "pin-cases.json").read_text(encoding="utf-8"))
    pin = pc["pin"]
    failures: list[str] = []
    for case in pc["cases"]:
        rec = case["record"]
        actual = (
            rec["public_schema_commit"] == pin["public_schema_commit"]
            and rec["public_schema_version"] == pin["public_schema_version"]
            and rec["public_schema_sha256"] == pin["public_schema_sha256"]
        )
        if actual != bool(case["accepted"]):
            failures.append(case["name"])
    return len(failures) == 0, {"cases_checked": len(pc["cases"]), "failures": failures}


def check_schemas() -> tuple[bool, dict[str, Any]]:
    idx = json.loads((ROOT / "conformance-index.json").read_text(encoding="utf-8"))
    exp = idx["fixture_counts"]
    cert_schema = json.loads((ROOT / "schemas" / "certificate.schema.json").read_text(encoding="utf-8"))
    decl_schema = json.loads(
        (ROOT / "schemas" / "declaration-reference" / "declaration-reference-v1.schema.json").read_text(encoding="utf-8")
    )
    valid_cert = sorted((ROOT / "schemas" / "fixtures" / "valid").glob("*.json"))
    invalid_cert = sorted((ROOT / "schemas" / "fixtures" / "invalid").glob("*.json"))
    valid_decl = sorted((ROOT / "schemas" / "declaration-reference" / "fixtures" / "valid").glob("*.json"))
    invalid_decl = sorted((ROOT / "schemas" / "declaration-reference" / "fixtures" / "invalid").glob("*.json"))

    errors: list[str] = []
    if len(valid_cert) != int(exp["cert_valid"]):
        errors.append(f"count_mismatch:cert_valid:{len(valid_cert)}!={exp['cert_valid']}")
    if len(invalid_cert) != int(exp["cert_invalid"]):
        errors.append(f"count_mismatch:cert_invalid:{len(invalid_cert)}!={exp['cert_invalid']}")
    if len(valid_decl) != int(exp["decl_valid"]):
        errors.append(f"count_mismatch:decl_valid:{len(valid_decl)}!={exp['decl_valid']}")
    if len(invalid_decl) != int(exp["decl_invalid"]):
        errors.append(f"count_mismatch:decl_invalid:{len(invalid_decl)}!={exp['decl_invalid']}")

    # Always parse every schema and fixture JSON with stdlib json.loads() even if jsonschema is absent
    parsed_valid_cert = [(fp.name, json.loads(fp.read_text(encoding="utf-8"))) for fp in valid_cert]
    parsed_invalid_cert = [(fp.name, json.loads(fp.read_text(encoding="utf-8"))) for fp in invalid_cert]
    parsed_valid_decl = [(fp.name, json.loads(fp.read_text(encoding="utf-8"))) for fp in valid_decl]
    parsed_invalid_decl = [(fp.name, json.loads(fp.read_text(encoding="utf-8"))) for fp in invalid_decl]
    total_parsed = len(parsed_valid_cert) + len(parsed_invalid_cert) + len(parsed_valid_decl) + len(parsed_invalid_decl)

    try:
        import jsonschema  # type: ignore
    except ImportError:
        return len(errors) == 0, {
            "fixtures_parsed": total_parsed,
            "draft202012_validation": "skipped (install jsonschema for full Draft 2020-12 checks)",
            "errors": errors,
        }

    cert_v = jsonschema.Draft202012Validator(cert_schema)
    decl_v = jsonschema.Draft202012Validator(decl_schema)
    passed = 0
    for name, doc in parsed_valid_cert:
        if list(cert_v.iter_errors(doc)):
            errors.append(f"valid_failed:{name}")
        else:
            passed += 1
    for name, doc in parsed_invalid_cert:
        if not list(cert_v.iter_errors(doc)):
            errors.append(f"invalid_passed:{name}")
        else:
            passed += 1
    for name, doc in parsed_valid_decl:
        if list(decl_v.iter_errors(doc)):
            errors.append(f"decl_valid_failed:{name}")
        else:
            passed += 1
    for name, doc in parsed_invalid_decl:
        if not list(decl_v.iter_errors(doc)):
            errors.append(f"decl_invalid_passed:{name}")
        else:
            passed += 1
    return len(errors) == 0, {"fixtures_validated": passed, "errors": errors}


def check_rfc3161(allow_unsealed: bool = False) -> tuple[bool, dict[str, Any]]:
    tsr = ROOT / "MANIFEST.sha256.tsr"
    manifest = ROOT / "MANIFEST.sha256"
    if not tsr.is_file():
        if allow_unsealed:
            return True, {"status": "unsealed_allowed_by_flag"}
        return False, {"error": "MANIFEST.sha256.tsr missing (pass --allow-unsealed for pre-seal checks)"}
    if not shutil.which("openssl"):
        return False, {"error": "openssl not found on PATH; cannot verify RFC 3161 seal", "tsr_sha256": hashlib.sha256(tsr.read_bytes()).hexdigest()}
    ca_candidates = [
        pathlib.Path("/etc/ssl/certs/ca-certificates.crt"),
        pathlib.Path("/etc/pki/tls/certs/ca-bundle.crt"),
    ]
    ca = next((str(p) for p in ca_candidates if p.is_file()), None)
    cmd = ["openssl", "ts", "-verify", "-in", str(tsr), "-data", str(manifest)]
    if ca:
        cmd.extend(["-CAfile", ca])
    res = subprocess.run(cmd, capture_output=True, text=True)
    ok = res.returncode == 0 and "Verification: OK" in res.stdout
    return ok, {
        "verified": ok,
        "tsr_sha256": hashlib.sha256(tsr.read_bytes()).hexdigest(),
        "stdout": res.stdout.strip(),
        "stderr": res.stderr.strip(),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--json", action="store_true", help="Emit machine-readable JSON verification summary")
    ap.add_argument("--allow-unsealed", action="store_true", help="Permit missing MANIFEST.sha256.tsr for pre-seal checks")
    args = ap.parse_args()

    checks = {
        "manifest": check_manifest(),
        "vector_assets": check_vector_assets(),
        "declaration_pin_cases": check_pin_cases(),
        "schema_conformance": check_schemas(),
        "rfc3161_seal": check_rfc3161(allow_unsealed=args.allow_unsealed),
    }
    overall = all(ok for ok, _ in checks.values())
    payload = {"ok": overall, "checks": {k: {"ok": ok, **detail} for k, (ok, detail) in checks.items()}}
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        status = "VERIFY_OK" if overall else "VERIFY_FAIL"
        print(f"{status}: manifest={checks['manifest'][1].get('files_checked')} files, assets={checks['vector_assets'][1].get('assets_checked')}, pin_cases={checks['declaration_pin_cases'][1].get('cases_checked')}, schemas={checks['schema_conformance'][1].get('fixtures_validated', 'skipped')}, rfc3161={checks['rfc3161_seal'][1].get('verified', checks['rfc3161_seal'][1].get('status'))}")
        if not overall:
            print(json.dumps(payload, indent=2), file=sys.stderr)
    return 0 if overall else 1


if __name__ == "__main__":
    sys.exit(main())
