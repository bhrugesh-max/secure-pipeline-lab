# secure-pipeline-lab

A home-lab project: a small Python (Flask) API with a GitHub Actions security
pipeline that scans the **application code**, its dependencies, its container
image and its infrastructure code on every pull request. It fails the build only
on findings worth stopping for, and writes a one-page triage summary so a
developer can see what to fix without opening four tool reports.

## What runs on every pull request

```mermaid
flowchart LR
    PR[Pull request] --> T[Unit tests]
    PR --> G[Gitleaks<br/>secrets in git history]
    PR --> S[Semgrep<br/>SAST: custom + public rules]
    PR --> F[Trivy fs<br/>dependencies, IaC, secrets]
    PR --> B[Docker build] --> I[Trivy image<br/>OS + library CVEs]
    G & S & F & I --> R[SARIF results]
    R --> CS[GitHub Security tab]
    R --> TR[triage_summary.py<br/>normalize, de-duplicate, gate]
    TR -->|HIGH or CRITICAL| X[Fail build]
    TR -->|otherwise| OK[Pass + summary]
```

| Check | Tool | Catches |
| --- | --- | --- |
| Secrets | Gitleaks (full git history) | API keys, tokens and passwords, including ones deleted in a later commit |
| SAST | Semgrep: `.semgrep/rules.yml` plus `p/python`, `p/flask`, `p/dockerfile` | SQL injection, command injection, Flask debug mode, risky Dockerfile patterns |
| Dependencies | Trivy fs | Known CVEs in `requirements.txt` packages |
| IaC | Trivy fs (misconfig) | Terraform problems such as a public or unencrypted S3 bucket (`infra/main.tf`) |
| Container | Trivy image | CVEs in the base image and installed packages |

A weekly scheduled run re-scans `main`, because new CVEs get published against
code that hasn't changed.

## How the noise is kept down

Developers stop reading a gate that cries wolf, so the pipeline is tuned for signal:

- **Gate on HIGH and CRITICAL only.** Medium and low findings show up in the
  summary and the Security tab but don't block a merge. Change `FAIL_ON` in the
  workflow to tighten it.
- **`--ignore-unfixed` for CVEs.** A vulnerability with no released fix can't be
  acted on in a pull request; it's tracked, not blocked.
- **De-duplication.** When two tools flag the same file and line for the same
  kind of issue (for example Gitleaks and Trivy both finding one key), the
  summary shows it once.
- **Exceptions expire.** Accepted risks go in `.trivyignore.yaml` with a reason
  and an `expired_at` date. When the date passes, the finding blocks again and
  gets re-reviewed.
- **Secrets are always critical.** The summary says to rotate the key first,
  because deleting it from the code does not remove it from git history.

## Supply-chain choices in the pipeline itself

- Scanners run from their official container images pinned by version, not
  through third-party marketplace actions. Only GitHub's own actions are used.
  For stricter pinning, swap the tags for image digests and pin the actions to
  commit SHAs.
- The workflow token is read-only by default; only the scan job gets
  `security-events: write` to upload results.

## See the gate fail (demo)

`examples/pr-demo/bad_routes.py` contains a fake AWS key, a SQL injection and a
command injection. It is excluded from scanning where it sits. To watch the
pipeline catch it:

1. Create a branch: `git checkout -b demo-bad-code`
2. Copy the file into the app: `copy examples\pr-demo\bad_routes.py app\` (PowerShell) or `cp examples/pr-demo/bad_routes.py app/`
3. Commit, push and open a pull request.
4. The `security` check fails. The job summary lists the three blocking findings
   with file, line and the fix.
5. Close the pull request without merging and delete the branch.

## Run it locally

```bash
pip install -r requirements.txt pytest
pytest -q
python scripts/triage_summary.py --sarif-dir tests/fixtures --fail-on HIGH
```

## Layout

```
app/                      Flask API (parameterized SQL, input validation, debug off)
tests/                    App tests and triage-script tests (with SARIF fixtures)
scripts/triage_summary.py Normalizes SARIF from all scanners, de-duplicates, gates
.semgrep/rules.yml        Custom Semgrep rules with CWE and fix guidance
.github/workflows/        security.yml
infra/main.tf             Example S3 bucket for IaC scanning (never applied)
Dockerfile                Slim, non-root image with a health check
.trivyignore.yaml         Accepted risks, each with a reason and expiry
.gitleaks.toml            Allowlist for the demo fixture only
examples/pr-demo/         Intentionally insecure code for the demo
```

## Next steps

- Diff-aware scanning on pull requests (`semgrep ci` with a baseline) so only
  new findings block.
- Open a ticket automatically for HIGH findings on `main`, with an SLA by severity.
- Sign the image and generate an SBOM (Syft and Cosign).
