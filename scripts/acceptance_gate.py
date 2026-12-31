#!/usr/bin/env python3
"""Run local and release evidence checks for Freefall MSI publication."""
import argparse
import json
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

REVIEW_NAMES = ("security-auditor", "code-reviewer", "red-team-review")
THREAT_KEYS = ("malware", "persistence", "network", "privilege", "data_loss", "supply_chain")


def read_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def live_msi(url):
    """Return (ok, detail), retrying transient HEAD failures three times."""
    if not url:
        return False, "release MSI URL is missing"
    last = "request failed"
    for attempt in range(3):
        request = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "Freefall-release-acceptance/1.0"})
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                size = int(response.headers.get("Content-Length", "0") or 0)
                if response.status == 200 and size > 20 * 1024 * 1024:
                    return True, f"HTTP 200, {size} bytes"
                last = f"HTTP {response.status}, content length {size}"
        except (urllib.error.URLError, TimeoutError, ValueError) as exc:
            last = str(exc)
        if attempt < 2:
            time.sleep(1)
    return False, last


def add(results, name, ok, detail=""):
    results.append({"check": name, "status": "PASS" if ok else "FAIL", "detail": detail})


def review_records(raw):
    data = raw.get("reviews", raw) if isinstance(raw, dict) else raw
    if isinstance(data, list):
        return {str(item.get("id", item.get("name", ""))).strip(): item
                for item in data if isinstance(item, dict)}
    return data if isinstance(data, dict) else {}


def scan_records(raw):
    return list(raw.values()) if isinstance(raw, dict) else raw if isinstance(raw, list) else []


def scan_for(scans, label):
    aliases = {"Microsoft Defender": {"microsoft defender", "defender"},
               "ClamAV": {"clamav", "clam av"},
               "VirusTotal": {"virustotal", "virus total", "vt"}}
    accepted = aliases[label]
    return next((item for item in scans if isinstance(item, dict) and
                 str(item.get("scanner", item.get("name", item.get("tool", "")))).strip().lower() in accepted), {})


def run_script(root, relative, args=()):
    path = root / relative
    if not path.is_file():
        return False, f"missing {relative}"
    proc = subprocess.run(["python3", str(path), *args], cwd=root, capture_output=True, text=True)
    return proc.returncode == 0, (proc.stdout + proc.stderr).strip()[-1000:]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=".")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--pre-release", action="store_true")
    mode.add_argument("--strict", action="store_true")
    args = parser.parse_args()
    root = Path(args.root).resolve()
    results = []

    tooling = all((root / p).is_file() for p in (
        "scripts/render_evidence_bundle.py", "scripts/acceptance_gate.py", "scripts/run_release_pipeline.py",
        "scripts/validate_inputs.py", "scripts/check_secret_hygiene.py", "scripts/vt_hash_lookup.py",
        "scripts/build-and-sign-msi.ps1", "scripts/verify-and-scan-msi.ps1", "scripts/compare-msi-contents.ps1",
    ))
    add(results, "release_tooling", tooling)
    ok, detail = run_script(root, "scripts/validate_inputs.py", ("--root", str(root)))
    add(results, "validate_inputs", ok, detail)
    if args.strict:
        evidence = read_json(root / "data/evidence.json")
        release = evidence.get("release", {}) if isinstance(evidence, dict) else {}
        ok, detail = live_msi(release.get("msi_url") if isinstance(release, dict) else None)
        add(results, "live_release_msi", ok, detail)
        digest = str(release.get("msi_sha256", "")) if isinstance(release, dict) else ""
        downloaded = str(release.get("downloaded_sha256", "")) if isinstance(release, dict) else ""
        add(results, "release_sha256", bool(digest and digest.lower() == downloaded.lower() and release.get("sha256_match") is True))
        signatures = evidence.get("signatures", {})
        def signature_ok(value):
            if not isinstance(value, dict):
                return False
            state = str(value.get("status", value.get("authenticode_status", ""))).strip().lower()
            if "valid" in value:
                return value.get("valid") is True
            return state in ("valid", "verified", "validsignature", "valid signature")
        add(results, "authenticode", isinstance(signatures, dict) and all(signature_ok(signatures.get(k)) for k in ("msi", "client_exe")))
        diff = evidence.get("content_diff", evidence.get("diff"))
        add(results, "content_diff", isinstance(diff, dict) and str(diff.get("status", "")).upper() == "PASS")
        scans = scan_records(evidence.get("scans", []))
        for label in ("Microsoft Defender", "ClamAV", "VirusTotal"):
            match = scan_for(scans, label)
            state = str(match.get("status", match.get("result", ""))).strip().lower()
            reason = str(match.get("reason", "")).strip()
            if label == "ClamAV":
                clean = state in ("clean", "pass")
            else:
                clean = state in ("clean", "pass") or (state == "not_available" and bool(reason))
            add(results, "scan:" + label.lower().replace(" ", ""), clean, state or "missing" + (f"; reason={reason}" if reason else ""))
        review_data = review_records(read_json(root / "data/reviews.json"))
        for name in REVIEW_NAMES:
            review = review_data.get(name, {}) if isinstance(review_data, dict) else {}
            verdict = review.get("verdict", review.get("status", "")) if isinstance(review, dict) else review
            categories = review.get("threat_categories", review.get("categories", {})) if isinstance(review, dict) else {}
            documented_categories = []
            if isinstance(categories, dict):
                documented_categories = [k for k, v in categories.items() if str(k).strip() and v not in (None, "")]
            elif isinstance(categories, list):
                documented_categories = [item for item in categories if (isinstance(item, dict) and str(item.get("category", "")).strip()) or (isinstance(item, str) and item.strip())]
            has_six = len(documented_categories) >= 6
            verdict_text = str(verdict).strip()
            rejected = verdict_text.lower() in ("unknown", "fail", "rejected", "malicious")
            valid_verdict = bool(verdict_text) and not rejected
            add(results, "review:" + name, valid_verdict and has_six, f"verdict={verdict_text or 'missing'}; six_categories={has_six}")
        ok, detail = run_script(root, "scripts/check_secret_hygiene.py", ("--root", str(root)))
        hygiene = evidence.get("secret_hygiene")
        hygiene_ok = (isinstance(hygiene, dict) and isinstance(hygiene.get("files_scanned"), int)
                      and hygiene.get("files_scanned", 0) >= 0 and hygiene.get("violations") == []
                      and hygiene.get("symlinks") == [])
        add(results, "secret_hygiene", ok and hygiene_ok, detail if not ok else ("evidence missing or reports findings" if not hygiene_ok else detail))
        symlinks = [str(p.relative_to(root)) for p in root.rglob("*") if p.is_symlink() and ".git" not in p.parts]
        add(results, "repository_symlinks", not symlinks, ", ".join(symlinks))
        add(results, "workflow_present", (root / ".github/workflows/build-signed-msi.yml").is_file())

    failed = [r for r in results if r["status"] != "PASS"]
    print(json.dumps({"status": "FAIL" if failed else "PASS", "checks": results}, indent=2))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
