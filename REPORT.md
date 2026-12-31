# Freefall MSI release verification

## Local verification

All required local gates passed in this workspace on 2026-12-31:

| Check | Result | Evidence |
| --- | --- | --- |
| `python3 scripts/validate_inputs.py --root .` | PASS (exit 0) | All 12 required files present (including `.github/workflows/build-signed-msi.yml`); 14 workflow action references match 40-char pinned SHAs; `publish-build-failure-log` guard verified without a `github.repository` literal and with secret redaction; manifest digests, JSON data, and symlink check passed. |
| `python3 scripts/check_secret_hygiene.py --root .` | PASS (exit 0) | 32 files scanned; 0 findings. |
| `python3 scripts/acceptance_gate.py --root . --pre-release` | PASS (exit 0) | `release_tooling` and `validate_inputs` passed. |
| Symlinks | PASS | Zero symlinks found in the repository tree. |
| Hardcoded repository names in `.github/` and `scripts/` | PASS | Zero stale organization/repository literals in `.github/` or `scripts/`. |
| `node --check` on portal modules | PASS | All 8 JS modules (`main.js`, `shared/*.js`, `features/*/*.js`) passed syntax verification. |

## Root-cause & audit fixes included

- **Workflow restored & guard verified (`.github/workflows/build-signed-msi.yml`, `scripts/validate_inputs.py`):** Restored `.github/workflows/build-signed-msi.yml` from run `52998346968` (`01e82838c6d2c149a8ab91ee87b8483b0fa12130`), removed the hardcoded `github.repository` comparison from `publish-build-failure-log` (retaining `always() && needs.build-and-sign-windows.result == 'failure' && github.ref == 'refs/heads/main' && (github.event_name == 'push' || github.event_name == 'workflow_dispatch')`), preserved secret redaction prior to pushing `diag`, captured Steps 9–11 errors into `out/build.log`, and updated `scripts/validate_inputs.py` to fail whenever `.github/workflows/build-signed-msi.yml` is absent or its guard/redaction drifts.
- **Wrapper WiX & upstream check fixes (`scripts/build-and-sign-msi.ps1`):** Reconciled against pinned upstream `walidboulanouar/freefall@fa158a33c32015ba89e0bc81e23e38678ca09824` (`clients/windows/packaging/build-msi.ps1` lines 242–254: `& $Wix extension add $UiExt` and `& $Wix build ... -arch x64 -ext $UiExt -d "Version=$Version" -d "StageDir=$Stage" -d "LicenseRtf=$LicenseRtf" -o $Msi` run inside `out\`; `check_msi.py tables <msi>`; `check-msi.ps1 -Msi <msi> -Version $Version`) versus the failing run `52998346968` wrapper (`01e82838`). Live confirmation against a fresh Windows runner `diag/out/build.log` remains pending live CI dispatch.
- **Verified private key purge before recording success (`scripts/build-and-sign-msi.ps1`):** Captures the ephemeral certificate's CNG/CAPI private key container metadata upon creation, purges both the certificate store entry and the underlying key container in `finally`, explicitly checks `[CngKey]::Exists(...)` and user crypto key files, and writes `build-sign-meta.json` (`private_key_purged = true`) only after verified removal succeeds.
- **Stale run selection & incomplete release enforcement (`scripts/run_release_pipeline.py`):** Tracks dispatched runs by requiring `databaseId > max_previous_id`, matching `headBranch`, `headSha`, `event == "workflow_dispatch"`, and `createdAt >= dispatch_started_at - 5s`, locking onto the discovered run ID; requires all three release assets (`Freefall-windows-x64.msi`, `Freefall-v0.6.0-SelfSigned.cer`, `evidence-bundle.json`) with positive byte sizes in addition to workflow `success` and verified MSI SHA-256.
- **Portal fail-closed fixes (`features/trust-guide/trust-guide.js`, `data/evidence.json`, `main.js`, `features/downloads/downloads.js`, `index.html`):** Withheld `.cer`/`.pem` links until certificate metadata and publication are present, preserved the `#gate-banner` fatal load error when `data/evidence.json` fails to load while still withholding downloads, and added an inline SVG favicon to prevent `/favicon.ico` 404s.

## Live CI status

Live CI dispatch, diagnostic `diag/out/build.log` capture from a new `main` run, and live `v0.6.0-signed` release publication remain blocked in this environment: this directory is not a Git checkout with a configured remote (`git status` reports not a git repository), and `gh auth status` exits 1 (`You are not logged into any GitHub hosts`). No live workflow run was dispatched, no new redacted failure log was captured, and no `v0.6.0-signed` release assets were published or verified from this container; `release-verification-report.json` therefore records `status: "blocked"` with `null` live run/asset fields rather than fabricated values.
