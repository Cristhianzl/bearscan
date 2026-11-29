#!/usr/bin/env bash
# End-to-end check of the bearscan Kali image: every external tool must run against real inputs.
# Usage: tests/e2e/kali_smoke.sh <image>
set -euo pipefail

image="${1:?usage: kali_smoke.sh <image>}"
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

repo="${work}/repo"
mkdir -p "${repo}"
cd "${repo}"
git init -q
git config user.name e2e
git config user.email e2e@example.com
# The fake key is split so this script never contains a credential-shaped string.
printf 'STRIPE_SECRET_KEY=%s%s\n' "sk_" "live_51Hx8QpLmT4vWz9RkYc2NbJdF7sGa" > .env
git add -A && git commit -qm "add config"
git rm -q .env && git commit -qm "stop tracking .env"
printf 'const { exec } = require("child_process");\nmodule.exports = (req) => exec("ls " + req.query.dir);\n' > files.js
printf '{"name":"e2e","lockfileVersion":3,"packages":{"":{"dependencies":{"lodash":"4.17.15"}},"node_modules/lodash":{"version":"4.17.15"}}}\n' > package-lock.json
printf 'FROM python:latest\nCOPY . /app\nCMD ["python", "/app/main.py"]\n' > Dockerfile
git add -A && git commit -qm "add app"

docker run --rm --volume "${repo}:/scan:ro" "${image}" scan --path /scan --no-review --json > "${work}/path.json"

docker run --rm --volume "${here}:/e2e:ro" --entrypoint bash "${image}" -c '
  set -e
  cd /tmp
  openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -subj /CN=localhost -days 1 2>/dev/null
  python3 /e2e/fixture_site.py 8088 8443 /tmp/cert.pem /tmp/key.pem >/dev/null 2>&1 &
  sleep 2
  bearscan scan --url https://localhost:8443/ --json
' > "${work}/url.json"

python3 - "${work}/path.json" "${work}/url.json" <<'PY'
import json
import sys

path_run, url_run = (json.load(open(name, encoding="utf-8")) for name in sys.argv[1:3])


def states(run):
    return {tool["name"]: tool["state"] for tool in run["tools"]}


failures = []
expected = {
    "path": (
        states(path_run),
        {"gitleaks": "ran", "trufflehog": "ran", "semgrep": "ran", "trivy": "ran", "osv-scanner": "ran"},
    ),
    "url": (
        states(url_run),
        {"playwright": "ran", "testssl.sh": "ran", "sslscan": "skipped", "whatweb": "ran", "nuclei": "ran"},
    ),
}
for mode, (actual, wanted) in expected.items():
    for tool, state in wanted.items():
        if actual.get(tool) != state:
            failures.append(f"{mode}: {tool} is {actual.get(tool)}, expected {state}")

rules = {finding["rule_id"] for finding in path_run["findings"]}
for prefix in ("gitleaks.", "osv-scanner.", "trivy.", "js.command-injection"):
    if not any(rule.startswith(prefix) for rule in rules):
        failures.append(f"path: no finding from {prefix}")
url_rules = {finding["rule_id"] for finding in url_run["findings"]}
for prefix in ("testssl.sh.", "nuclei.", "web.sensitive-fields", "web.cors-reflected-origin", "web.secret-"):
    if not any(rule.startswith(prefix) for rule in url_rules):
        failures.append(f"url: no finding from {prefix}")

print(json.dumps({"path": states(path_run), "url": states(url_run), "url_rules": sorted(url_rules)}, indent=2))
if failures:
    print("\n".join(failures), file=sys.stderr)
    sys.exit(1)
print("Kali image end-to-end check passed.")
PY
