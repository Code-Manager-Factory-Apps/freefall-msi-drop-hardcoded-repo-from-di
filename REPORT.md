# Freefall MSI release verification

## Local verification

All required local gates passed in this lane on 2026-12-31:

| Check | Result | Evidence |
| --- | --- | --- |
| `python3 scripts/validate_inputs.py --root .` | PASS (exit 0) | 11 required files present; upstream/action pins, manifest digests, evidence/review JSON, and symlink check passed. |
| `python3 scripts/check_secret_hygiene.py --root .` | PASS (exit 0) | 33 files scanned; 0 findings. |
| `python3 scripts/acceptance_gate.py --root . --pre-release` | PASS (exit 0) | `release_tooling` and `validate_inputs` passed. |
| Symlinks | PASS | `find . -type l -print` returned no paths. |
| Hardcoded repository names in `.github/` and `scripts/` | PASS | Search for the stale organization/repository names returned no matches. |

A cleaned-up `/tmp` end-to-end fixture also passed. `render_evidence_bundle.py` normalized MSI/client signature fields, certificate metadata, list-form reviews and scanner results; mirrored content diff and hygiene data; wrote the evidence bundle and MSI checksum. Fixture assertions passed, followed by `acceptance_gate.py --root <fixture> --pre-release` (exit 0).

## Root-cause fixes included

- Removed the repository-name comparison from the failure-log publishing job condition, leaving the specified failure, `main`, and push/workflow-dispatch checks.
- Corrected the MSI wrapper's WiX 5.0.2 extension/build invocation and upstream MSI check invocations.
- Hardened MSI content comparison to constrain permitted differences and report structured counts and file lists.
- Fixed evidence rendering for signatures, scans, reviews, certificate metadata, diff and hygiene fields; tightened the release acceptance rules.
- Updated the pipeline runner to infer the repository from Git/GitHub context, fetch the diagnostic log on failure, and report release assets.

## Live CI status

Live verification is blocked before dispatch. `git remote -v` returned no remotes, and `gh auth status` exited 1 with: “You are not logged into any GitHub hosts.” This lane is also prohibited from running `git push`. No workflow run was started, no diagnostic build log was available, and no live release or assets were verified. Therefore there is no run ID, conclusion, failing log line, asset size, or SHA-256 to report; these values are deliberately absent from `release-verification-report.json`.
