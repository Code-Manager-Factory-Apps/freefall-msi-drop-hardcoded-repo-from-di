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
from pathlib import Path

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


def gh(repo, *args, check=True):
    cmd = ["gh", *args]
    if repo:
        cmd += ["--repo", repo]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if check and result.returncode:
        raise RuntimeError(result.stderr.strip() or result.stdout.strip() or f"gh exited {result.returncode}")
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo", default=None, help="GitHub repository (owner/name); auto-detected when omitted")
    p.add_argument("--workflow", default="build-signed-msi.yml")
    p.add_argument("--ref", default="main")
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
        before = gh(repo, "run", "list", "--workflow", args.workflow, "--branch", args.ref, "--limit", "1", "--json", "databaseId").stdout
        previous = json.loads(before)
        previous_id = previous[0]["databaseId"] if previous else None
        if not args.no_dispatch:
            gh(repo, "workflow", "run", args.workflow, "--ref", args.ref)
        deadline = time.monotonic() + args.timeout
        run = None
        while time.monotonic() < deadline:
            listed = json.loads(gh(repo, "run", "list", "--workflow", args.workflow, "--branch", args.ref, "--limit", "5", "--json", "databaseId,status,conclusion,headBranch,createdAt,url,event").stdout)
            candidates = [item for item in listed if item.get("headBranch") == args.ref and item.get("databaseId") != previous_id]
            if args.no_dispatch:
                candidates = [item for item in listed if item.get("headBranch") == args.ref]
            if candidates:
                run = candidates[0]
                if run.get("status") == "completed":
                    break
            time.sleep(args.poll_seconds)
        if not run:
            raise RuntimeError("timed out waiting for a workflow run")
        if run.get("status") != "completed":
            gh(repo, "run", "watch", str(run["databaseId"]), "--exit-status", check=False)
            refreshed = json.loads(gh(repo, "run", "view", str(run["databaseId"]), "--json", "databaseId,status,conclusion,url").stdout)
            run.update(refreshed)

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
        ]
        asset = next((a for a in raw_assets if a.get("name") == "Freefall-windows-x64.msi"), None)
        downloaded_sha = None
        msi_verified = False
        if asset:
            with tempfile.TemporaryDirectory(prefix="freefall-release-") as temp_dir:
                gh(repo, "release", "download", args.tag, "--pattern", asset["name"], "--dir", temp_dir)
                msi = Path(temp_dir) / asset["name"]
                downloaded_sha = hashlib.sha256(msi.read_bytes()).hexdigest()
                # GitHub release assets expose their digest as sha256:<hex>.
                advertised = str(asset.get("digest", ""))
                msi_verified = bool(advertised) and advertised.lower() == "sha256:" + downloaded_sha
                if not advertised:
                    sums = next((a for a in raw_assets if a.get("name") == "SHA256SUMS.txt"), None)
                    if sums:
                        gh(repo, "release", "download", args.tag, "--pattern", sums["name"], "--dir", temp_dir)
                        line = next((line for line in (Path(temp_dir) / sums["name"]).read_text(encoding="utf-8").splitlines() if line.endswith("  " + asset["name"])), "")
                        advertised = line.split()[0] if line else ""
                        msi_verified = bool(advertised) and advertised.lower() == downloaded_sha
        report = {
            "repo": repo,
            "workflow_run_id": run.get("databaseId"),
            "workflow_run_url": run.get("url"),
            "workflow_conclusion": run.get("conclusion"),
            "release_tag": release.get("tagName"),
            "release_assets": release_assets,
            "msi_asset_present": bool(asset),
            "msi_filename": asset.get("name") if asset else None,
            "msi_size_bytes": asset.get("size") if asset else None,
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
        return 0 if run.get("conclusion") == "success" and asset and msi_verified else 1
    except (RuntimeError, OSError, ValueError, KeyError) as exc:
        print(f"release pipeline failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
