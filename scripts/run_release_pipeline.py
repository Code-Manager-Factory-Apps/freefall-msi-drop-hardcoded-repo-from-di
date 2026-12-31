#!/usr/bin/env python3
"""Dispatch, watch, and verify the signed MSI GitHub release."""
import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

REQUIRED_RELEASE_ASSETS: tuple[str, ...] = (
    "Freefall-windows-x64.msi",
    "Freefall-v0.6.0-SelfSigned.cer",
    "evidence-bundle.json",
)

_GITHUB_REMOTE_RE = re.compile(
    r"^(?:https?://(?:[^@/]+@)?|ssh://(?:[^@/]+@)?|git@)github\.com[:/]([^/]+)/([^/]+)$"
)
_DIAG_ERROR_RE = re.compile(
    r"(?:##\[error\]|\b(?:ERROR|FATAL)\b:|error\[E\d+\]:|:\s*error\b|\berror\s+(?:WIX|MSB)\d+|"
    r"NativeCommandError|RuntimeError:|CalledProcessError:|exited with\s+(?:code\s+)?[1-9]|"
    r"failed with\s+(?:exit\s+)?code\s+[1-9])",
    re.IGNORECASE,
)
_BENIGN_COUNT_RE = re.compile(r"\b0\s+error\(s\)", re.IGNORECASE)


def parse_github_repo_from_remote(url: str) -> str | None:
    """Extract 'owner/repo' from an HTTPS or SSH GitHub remote URL."""
    cleaned = url.strip().rstrip("/")
    match = _GITHUB_REMOTE_RE.match(cleaned)
    if not match:
        return None
    owner, repo_name = match.group(1), re.sub(r"\.git$", "", match.group(2))
    if not owner or not repo_name:
        return None
    return f"{owner}/{repo_name}"


def detect_repo(explicit_repo: str | None = None) -> str:
    """Return explicit repo or auto-detect from git origin remote or gh repo view."""
    if explicit_repo:
        return explicit_repo.strip()
    git_res = subprocess.run(
        ["git", "remote", "get-url", "origin"],
        capture_output=True,
        text=True,
    )
    if git_res.returncode == 0 and git_res.stdout.strip():
        parsed = parse_github_repo_from_remote(git_res.stdout.strip())
        if parsed:
            return parsed
    gh_res = subprocess.run(
        ["gh", "repo", "view", "--json", "nameWithOwner", "-q", ".nameWithOwner"],
        capture_output=True,
        text=True,
    )
    if gh_res.returncode == 0 and gh_res.stdout.strip():
        return gh_res.stdout.strip()
    raise RuntimeError("could not auto-detect GitHub repository; pass --repo owner/name")


def extract_failing_line(log_text: str) -> str | None:
    """Extract the most relevant failing line from a diag build log."""
    lines = [line.strip() for line in log_text.splitlines() if line.strip()]
    if not lines:
        return None
    for line in lines:
        if _BENIGN_COUNT_RE.search(line):
            continue
        if _DIAG_ERROR_RE.search(line):
            return line
    return lines[-1]


def fetch_diag_log(repo: str) -> tuple[str | None, str | None]:
    """Fetch diag/out/build.log via gh api or raw GitHub URL, returning (url, text)."""
    diag_url = f"https://raw.githubusercontent.com/{repo}/diag/out/build.log"
    api_res = subprocess.run(
        [
            "gh",
            "api",
            f"repos/{repo}/contents/out/build.log?ref=diag",
            "-H",
            "Accept: application/vnd.github.raw",
        ],
        capture_output=True,
        text=True,
    )
    if api_res.returncode == 0 and api_res.stdout:
        return diag_url, api_res.stdout
    try:
        with urllib.request.urlopen(diag_url, timeout=15) as resp:
            return diag_url, resp.read().decode("utf-8", errors="replace")
    except (urllib.error.URLError, TimeoutError, OSError):
        return diag_url, None


def gh(repo, *args, check=True, timeout=None):
    cmd = ["gh", *args]
    if repo:
        cmd += ["--repo", repo]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if check and result.returncode:
        raise RuntimeError(result.stderr.strip() or result.stdout.strip() or f"gh exited {result.returncode}")
    return result


def parse_iso_utc(value: str | None) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def resolve_ref_commit_sha(repo: str, ref: str, explicit_commit: str | None = None) -> str | None:
    """Resolve the intended commit SHA for ref via explicit arg, GitHub API, or local git."""
    if explicit_commit and explicit_commit.strip():
        return explicit_commit.strip()
    api_res = subprocess.run(
        ["gh", "api", f"repos/{repo}/commits/{ref}", "--jq", ".sha"],
        capture_output=True,
        text=True,
    )
    if api_res.returncode == 0 and api_res.stdout.strip():
        return api_res.stdout.strip()
    git_res = subprocess.run(
        ["git", "rev-parse", ref],
        capture_output=True,
        text=True,
    )
    if git_res.returncode == 0 and git_res.stdout.strip():
        return git_res.stdout.strip()
    return None


def select_workflow_run(
    listed: list[dict],
    *,
    ref: str,
    no_dispatch: bool,
    previous_ids: set[int],
    max_previous_id: int,
    dispatch_started_at: datetime | None,
    expected_sha: str | None = None,
    expected_event: str = "workflow_dispatch",
) -> dict | None:
    """Select the intended workflow run without matching stale prior runs."""
    candidates: list[dict] = []
    min_created_at = (dispatch_started_at - timedelta(seconds=5)) if dispatch_started_at else None

    for item in listed:
        if not isinstance(item, dict):
            continue
        if item.get("headBranch") != ref:
            continue
        run_id = item.get("databaseId")
        if not isinstance(run_id, int):
            continue
        if expected_sha and item.get("headSha") and item.get("headSha") != expected_sha:
            continue

        if no_dispatch:
            candidates.append(item)
            continue

        if run_id in previous_ids or run_id <= max_previous_id:
            continue
        if expected_event and item.get("event") != expected_event:
            continue
        if expected_sha and item.get("headSha") != expected_sha:
            continue
        if min_created_at is not None:
            created = parse_iso_utc(item.get("createdAt"))
            if created is not None and created < min_created_at:
                continue
        candidates.append(item)

    if not candidates:
        return None
    candidates.sort(key=lambda item: int(item["databaseId"]), reverse=True)
    return candidates[0]


def verify_required_assets(
    raw_assets: list[dict],
    required_names: tuple[str, ...] = REQUIRED_RELEASE_ASSETS,
) -> tuple[bool, list[str], dict[str, dict | None]]:
    """Require all release assets to be present with strictly positive integer byte sizes."""
    by_name: dict[str, dict] = {}
    for asset in raw_assets:
        if isinstance(asset, dict) and isinstance(asset.get("name"), str):
            by_name[asset["name"]] = asset

    matched: dict[str, dict | None] = {}
    missing_or_empty: list[str] = []
    for name in required_names:
        asset = by_name.get(name)
        matched[name] = asset
        size = asset.get("size") if isinstance(asset, dict) else None
        if not asset or not isinstance(size, int) or isinstance(size, bool) or size <= 0:
            missing_or_empty.append(name)

    return len(missing_or_empty) == 0, missing_or_empty, matched


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo", default=None, help="GitHub repository (owner/name); auto-detected when omitted")
    p.add_argument("--workflow", default="build-signed-msi.yml")
    p.add_argument("--ref", default="main")
    p.add_argument("--commit", default=None, help="Expected commit SHA for the workflow run; auto-resolved from --ref when omitted")
    p.add_argument("--tag", default="v0.6.0-signed")
    p.add_argument("--timeout", type=int, default=3600)
    p.add_argument("--poll-seconds", type=int, default=15)
    p.add_argument("--out", default="release-verification-report.json")
    p.add_argument("--no-dispatch", action="store_true", help="watch the latest run without dispatching")
    p.add_argument(
        "--fetch-diag",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="fetch diag/out/build.log when the workflow run fails (use --no-fetch-diag to disable)",
    )
    args = p.parse_args()
    try:
        repo = detect_repo(args.repo)
        expected_sha = resolve_ref_commit_sha(repo, args.ref, args.commit)
        before = gh(
            repo,
            "run",
            "list",
            "--workflow",
            args.workflow,
            "--branch",
            args.ref,
            "--limit",
            "20",
            "--json",
            "databaseId,headSha,event,createdAt",
        ).stdout
        previous = json.loads(before)
        previous_ids = {
            int(item["databaseId"])
            for item in previous
            if isinstance(item, dict) and isinstance(item.get("databaseId"), int)
        }
        max_previous_id = max(previous_ids, default=0)
        dispatch_started_at = None
        if not args.no_dispatch:
            dispatch_started_at = datetime.now(timezone.utc)
            gh(repo, "workflow", "run", args.workflow, "--ref", args.ref)

        deadline = time.monotonic() + args.timeout
        tracked_run_id: int | None = None
        run = None
        while time.monotonic() < deadline:
            if tracked_run_id is None:
                listed = json.loads(
                    gh(
                        repo,
                        "run",
                        "list",
                        "--workflow",
                        args.workflow,
                        "--branch",
                        args.ref,
                        "--limit",
                        "20",
                        "--json",
                        "databaseId,status,conclusion,headBranch,headSha,createdAt,url,event",
                    ).stdout
                )
                selected = select_workflow_run(
                    listed,
                    ref=args.ref,
                    no_dispatch=args.no_dispatch,
                    previous_ids=previous_ids,
                    max_previous_id=max_previous_id,
                    dispatch_started_at=dispatch_started_at,
                    expected_sha=expected_sha,
                    expected_event="workflow_dispatch",
                )
                if selected is not None:
                    tracked_run_id = int(selected["databaseId"])
                    run = selected
                    if run.get("status") == "completed":
                        break
                    continue
            else:
                refreshed = json.loads(
                    gh(
                        repo,
                        "run",
                        "view",
                        str(tracked_run_id),
                        "--json",
                        "databaseId,status,conclusion,headBranch,headSha,createdAt,url,event",
                    ).stdout
                )
                run = refreshed
                if run.get("status") == "completed":
                    break
            time.sleep(args.poll_seconds)

        if not run or tracked_run_id is None:
            raise RuntimeError("timed out waiting for the intended workflow run")
        if run.get("status") != "completed":
            raise RuntimeError(f"timed out waiting for workflow run {tracked_run_id} to complete")

        diag_log_url = None
        failing_line = None
        if run.get("conclusion") != "success" and args.fetch_diag:
            diag_log_url, diag_text = fetch_diag_log(repo)
            if diag_text:
                failing_line = extract_failing_line(diag_text)

        release_res = gh(repo, "release", "view", args.tag, "--json", "tagName,url,assets", check=False)
        release = json.loads(release_res.stdout) if release_res.returncode == 0 and release_res.stdout.strip() else {}
        raw_assets = release.get("assets", [])
        release_assets = [
            {"name": a.get("name"), "size": a.get("size"), "digest": a.get("digest")}
            for a in raw_assets
            if isinstance(a, dict)
        ]
        required_assets_ok, missing_or_empty_assets, matched_required = verify_required_assets(raw_assets)
        asset = matched_required.get("Freefall-windows-x64.msi")
        cer_asset = matched_required.get("Freefall-v0.6.0-SelfSigned.cer")
        evidence_asset = matched_required.get("evidence-bundle.json")

        downloaded_sha = None
        msi_verified = False
        if asset and isinstance(asset.get("size"), int) and asset["size"] > 0:
            with tempfile.TemporaryDirectory(prefix="freefall-release-") as temp_dir:
                gh(repo, "release", "download", args.tag, "--pattern", asset["name"], "--dir", temp_dir)
                msi = Path(temp_dir) / asset["name"]
                downloaded_sha = hashlib.sha256(msi.read_bytes()).hexdigest()
                # GitHub release assets expose their digest as sha256:<hex>.
                advertised = str(asset.get("digest", ""))
                msi_verified = bool(advertised) and advertised.lower() == "sha256:" + downloaded_sha
                if not advertised:
                    sums = next((a for a in raw_assets if isinstance(a, dict) and a.get("name") == "SHA256SUMS.txt"), None)
                    if sums:
                        gh(repo, "release", "download", args.tag, "--pattern", sums["name"], "--dir", temp_dir)
                        line = next((line for line in (Path(temp_dir) / sums["name"]).read_text(encoding="utf-8").splitlines() if line.endswith("  " + asset["name"])), "")
                        advertised = line.split()[0] if line else ""
                        msi_verified = bool(advertised) and advertised.lower() == downloaded_sha
        report = {
            "repo": repo,
            "expected_commit_sha": expected_sha,
            "workflow_run_id": run.get("databaseId"),
            "workflow_run_url": run.get("url"),
            "workflow_run_event": run.get("event"),
            "workflow_run_head_sha": run.get("headSha"),
            "workflow_conclusion": run.get("conclusion"),
            "release_tag": release.get("tagName"),
            "release_assets": release_assets,
            "required_assets": list(REQUIRED_RELEASE_ASSETS),
            "required_assets_present": required_assets_ok,
            "missing_or_empty_required_assets": missing_or_empty_assets,
            "msi_asset_present": bool(asset and isinstance(asset.get("size"), int) and asset["size"] > 0),
            "msi_filename": asset.get("name") if asset else None,
            "msi_size_bytes": asset.get("size") if asset else None,
            "cer_asset_present": bool(cer_asset and isinstance(cer_asset.get("size"), int) and cer_asset["size"] > 0),
            "cer_filename": cer_asset.get("name") if cer_asset else None,
            "cer_size_bytes": cer_asset.get("size") if cer_asset else None,
            "evidence_asset_present": bool(evidence_asset and isinstance(evidence_asset.get("size"), int) and evidence_asset["size"] > 0),
            "evidence_filename": evidence_asset.get("name") if evidence_asset else None,
            "evidence_size_bytes": evidence_asset.get("size") if evidence_asset else None,
            "downloaded_sha256": downloaded_sha,
            "msi_verified": msi_verified,
            "sha256_match": msi_verified,
            "diag_log_url": diag_log_url,
            "failing_line": failing_line,
        }
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2))
        release_complete = (
            run.get("conclusion") == "success"
            and required_assets_ok
            and bool(asset)
            and isinstance(asset.get("size"), int)
            and asset["size"] > 0
            and msi_verified
        )
        return 0 if release_complete else 1
    except (RuntimeError, OSError, ValueError, KeyError, subprocess.TimeoutExpired) as exc:
        print(f"release pipeline failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
