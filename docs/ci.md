# CI and the GitHub Action

bearscan fits a pipeline in two ways: the GitHub Action, which runs every tool from the Kali image, or the
CLI with `--sarif` and `--fail-on` on any CI system.

## GitHub Action

```yaml
name: bearscan

on:
  push:
    branches: [main]
  pull_request:

permissions: {}

jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write # upload SARIF to code scanning
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0 # full history, so gitleaks and trufflehog see deleted secrets
          persist-credentials: false
      - uses: cristhianzl/bearscan@v0.3.1
        id: bearscan
        with:
          fail-on: high
      - uses: github/codeql-action/upload-sarif@v4
        if: always() && steps.bearscan.outputs.sarif != ''
        with:
          sarif_file: ${{ steps.bearscan.outputs.sarif }}
```

Pin the action to a release. With a release tag, the action runs the image of the same version, so
`@v0.3.1` runs `ghcr.io/cristhianzl/bearscan:0.3.1`. If you pin a commit SHA instead, also set
`version: 0.3.1`; otherwise the image falls back to `latest`.

The step mounts the repository **read-only**, runs `bearscan scan --no-review`, writes the SARIF report to
the workspace, and fails when `fail-on` matches. The report is written before the step fails, which is why
the upload step uses `if: always()`. The `.bearscanignore` file in the repository is applied.

### Inputs

| Input | Default | Description |
|---|---|---|
| `path` | `.` | Directory to scan, relative to the workspace. SARIF locations are relative to it, so keep `.` for code scanning. |
| `url` | | URL of an environment you own to scan instead of the repository. |
| `fail-on` | `high` | Fail when an open finding at or above this severity remains. Empty never fails. |
| `sarif` | `bearscan.sarif` | Where to write the SARIF report, relative to the workspace. |
| `image` | `ghcr.io/cristhianzl/bearscan` | Container image to run. |
| `version` | release tag, else `latest` | Image tag. |

### Outputs

| Output | Description |
|---|---|
| `sarif` | Path of the SARIF report, relative to the workspace. Empty when the scan could not write it. |

### Scanning a preview environment

The container uses the runner's network, so a service started earlier in the same job is reachable on
`localhost`:

```yaml
      - run: docker compose up -d --wait
      - uses: cristhianzl/bearscan@v0.3.1
        with:
          url: http://localhost:8080/
          fail-on: high
```

Scan only environments you own or are authorized to test.

### No LLM review in CI

The action always runs with `--no-review`: CI runners have no Claude Code or Codex login, and findings in
pull requests should not depend on a model's answer. Triage locally with `bearscan scan`, accept what is
noise with `bearscan ignore --dismissed`, and commit `.bearscanignore`; the action then stays quiet about
those findings.

## Any other CI

Install bearscan and the tools, or use the image directly:

```bash
docker run --rm -v "$PWD:/scan:ro" -v "$PWD/out:/out" ghcr.io/cristhianzl/bearscan:0.3.1 \
  scan --path /scan --no-review --sarif /out/bearscan.sarif --fail-on high
```

| Exit code | Meaning |
|---|---|
| `0` | No open finding at or above `--fail-on` (or no `--fail-on`). |
| `1` | bearscan or a container step failed. |
| `2` | Invalid usage. |
| `3` | `--fail-on` matched. |

SARIF results carry `security-severity` (critical 9.5, high 8.0, medium 5.5, low 3.0, info 1.0), the CWE and
OWASP labels as tags, and a stable `partialFingerprints["bearscan/v1"]` so code scanning tracks the same
finding across runs. See [Output format](output-format.md#sarif).
