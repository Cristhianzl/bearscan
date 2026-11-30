#!/usr/bin/env bash
# Runs bearscan's container for the GitHub Action. Inputs arrive as environment variables, never
# interpolated into the script, so a crafted input cannot inject shell commands.
set -euo pipefail

version="${INPUT_VERSION:-}"
if [[ -z "$version" ]]; then
  if [[ "${ACTION_REF:-}" =~ ^v([0-9]+\.[0-9]+\.[0-9]+)$ ]]; then
    version="${BASH_REMATCH[1]}"
  else
    version="latest"
  fi
fi

out="${RUNNER_TEMP}/bearscan-action"
mkdir -p "$out"
mounts=(--volume "${out}:/out")
args=(scan --no-review --sarif /out/bearscan.sarif)
if [[ -n "${INPUT_FAIL_ON:-}" ]]; then
  args+=(--fail-on "$INPUT_FAIL_ON")
fi
if [[ -n "${INPUT_URL:-}" ]]; then
  args+=(--url "$INPUT_URL")
else
  target="$(cd "${GITHUB_WORKSPACE}/${INPUT_PATH:-.}" && pwd)"
  mounts+=(--volume "${target}:/scan:ro")
  args+=(--path /scan)
fi

status=0
# Host networking lets a URL scan reach a service started earlier in the same job on localhost.
docker run --rm --network host "${mounts[@]}" "${INPUT_IMAGE}:${version}" "${args[@]}" || status=$?

if [[ -f "${out}/bearscan.sarif" ]]; then
  cp "${out}/bearscan.sarif" "${GITHUB_WORKSPACE}/${INPUT_SARIF}"
  echo "sarif=${INPUT_SARIF}" >> "$GITHUB_OUTPUT"
fi
exit "$status"
