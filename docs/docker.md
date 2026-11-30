# Docker and the Kali image

Every release publishes a Kali Linux image with bearscan, all nine external tools, and a headless Chromium
installed:

```text
ghcr.io/cristhianzl/bearscan:<version>   # for example 0.3.0
ghcr.io/cristhianzl/bearscan:latest
```

The image is built for `linux/amd64` and `linux/arm64`, so it runs natively on Intel and Apple Silicon
machines. It is about 1 GB to download and 3.7 GB on disk, mostly Chromium, semgrep, and the nuclei and
trivy rule sets.

## `bearscan scan --docker`

The easiest way to get the full audit without installing any tool:

```bash
bearscan scan --docker                                  # the current directory
bearscan scan --docker --path ~/code/my-repo            # another repository
bearscan scan --docker --url https://staging.example.com
```

What happens:

1. bearscan starts `ghcr.io/cristhianzl/bearscan:<your bearscan version>`. Docker downloads it on the first
   run and reuses it afterwards.
2. Your repository is mounted **read-only** at `/scan`, and the container runs the built-in rules plus
   gitleaks, trufflehog, semgrep, trivy, and osv-scanner (or, for `--url`, the browser crawl and web checks
   plus testssl.sh, sslscan, whatweb, and nuclei). The container reports each stage back to your terminal,
   so the progress line shows which tool is running.
3. The container returns its findings as JSON and exits.
4. Your `.bearscanignore` is applied and the **LLM review runs on your machine**, with your own Claude
   Code, Codex, Ollama, or LiteLLM setup. Your LLM credentials never enter the container.
5. bearscan prints the report and saves the run, exactly as without `--docker`.

All other options work the same way (`--no-review`, `--llm`, `--json`, `--sarif`, `--fail-on`,
`--verify-secrets`, and so on).

### Choosing the image

bearscan uses the image tag that matches its own version. To use another image, such as one you built
yourself, set `BEARSCAN_DOCKER_IMAGE`:

```bash
BEARSCAN_DOCKER_IMAGE=ghcr.io/cristhianzl/bearscan:latest bearscan scan --docker
```

### Scanning a URL on your own machine

Inside the container, `localhost` is the container itself. To check a service running on your machine, use
`host.docker.internal` (Docker Desktop on macOS and Windows), or run bearscan without `--docker`.

## Running the image directly

You do not need bearscan installed on the host to use the image:

```bash
docker run --rm -v "$PWD:/scan:ro" ghcr.io/cristhianzl/bearscan scan --no-review
docker run --rm ghcr.io/cristhianzl/bearscan scan --url https://staging.example.com
```

Without a reviewer inside the container, these runs are deterministic only. Use `bearscan scan --docker`
from the host to add LLM triage. For CI, the [GitHub Action](ci.md) runs this image for you.

## What is inside

| Component | Source |
|---|---|
| Kali Linux rolling | `kalilinux/kali-rolling` |
| gitleaks, trufflehog, trivy, testssl.sh, sslscan, whatweb, nuclei, chromium | Kali packages |
| semgrep | `pipx install semgrep` |
| osv-scanner | GitHub release binary, verified against its published SHA-256 |
| nuclei templates, trivy checks | downloaded at build time, so scans start without a download |
| bearscan with Playwright | built from the release tag, using the system Chromium (`BEARSCAN_CHROMIUM=/usr/bin/chromium`) |

Git inside the image trusts every mounted directory (`safe.directory = *`), because mounted repositories
belong to your host user.

## Building it yourself

```bash
docker build -t bearscan:local .
BEARSCAN_DOCKER_IMAGE=bearscan:local bearscan scan --docker
```

`tests/e2e/kali_smoke.sh <image>` checks that every tool runs against real inputs, including an insecure
fixture website for `--url`; the [Docker workflow](../.github/workflows/docker.yml) runs it, and the GitHub
Action against that image, on every change and once a week, which catches a tool whose output format
changed.
