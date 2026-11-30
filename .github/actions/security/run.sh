#!/usr/bin/env bash
set -euo pipefail

workspace=${REVIEW_STACK_WORKSPACE:?workspace is required}
if [[ -n "${REVIEW_STACK_CONTROL:-}" ]]; then
  control=$REVIEW_STACK_CONTROL
else
  control=$(realpath "$GITHUB_ACTION_PATH/../../..")
fi
toolset=${REVIEW_STACK_TOOLSET:-pr}
cache=${RUNNER_TOOL_CACHE:-"$control/.cache"}/review-stack
mkdir -p "$cache"
# ponytail: one shared runner cache keeps workflow code small; replace with hosted tool cache only if download time matters.
# shellcheck source=/dev/null
source "$control/config/tools.env"

prepare_scan_workspace() {
  local temp
  temp=$(mktemp -d)
  if git -C "$workspace" rev-parse --verify HEAD >/dev/null 2>&1; then
    git clone --quiet --no-local "$workspace" "$temp/repo"
    scan_workspace="$temp/repo"
  else
    tar -C "$workspace" --exclude='./canaries' --exclude='./.git' -cf - . | tar -C "$temp" -xf -
    scan_workspace="$temp"
  fi
  if [[ "$workspace" == "$control" || -f "$workspace/canaries/opengrep/positive.js" && -f "$workspace/.github/actions/security/run.sh" ]]; then
    rm -rf "$scan_workspace/canaries" "$scan_workspace/config/gitleaks.toml"
  fi
}

prepare_scan_workspace

sha256_download() {
  local url=$1 expected=$2 output=$3
  if [[ -f "$output" ]] && [[ "$(sha256sum "$output" | awk '{print $1}')" == "$expected" ]]; then
    return 0
  fi
  local temp="${output}.new"
  curl --fail --silent --show-error --location "$url" --output "$temp"
  echo "$expected  $temp" | sha256sum --check --strict
  mv "$temp" "$output"
}

install_opengrep() {
  local bin="$cache/opengrep-$OPENGREP_VERSION"
  sha256_download "https://github.com/opengrep/opengrep/releases/download/$OPENGREP_VERSION/$OPENGREP_ASSET" "$OPENGREP_SHA256" "$bin"
  chmod 0755 "$bin"
  OPENGREP="$bin"
}

install_gitleaks() {
  local archive="$cache/$GITLEAKS_ASSET" dir="$cache/gitleaks-$GITLEAKS_VERSION"
  sha256_download "https://github.com/gitleaks/gitleaks/releases/download/$GITLEAKS_VERSION/$GITLEAKS_ASSET" "$GITLEAKS_SHA256" "$archive"
  if [[ ! -x "$dir/gitleaks" ]]; then
    rm -rf "$dir.new"
    mkdir "$dir.new"
    tar -xzf "$archive" -C "$dir.new"
    mv "$dir.new" "$dir"
  fi
  GITLEAKS="$dir/gitleaks"
}

install_trivy() {
  local archive="$cache/$TRIVY_ASSET" dir="$cache/trivy-$TRIVY_VERSION"
  sha256_download "https://github.com/aquasecurity/trivy/releases/download/$TRIVY_VERSION/$TRIVY_ASSET" "$TRIVY_SHA256" "$archive"
  if [[ ! -x "$dir/trivy" ]]; then
    rm -rf "$dir.new"
    mkdir "$dir.new"
    tar -xzf "$archive" -C "$dir.new"
    mv "$dir.new" "$dir"
  fi
  TRIVY="$dir/trivy"
}

install_trufflehog() {
  local archive="$cache/$TRUFFLEHOG_ASSET" dir="$cache/trufflehog-$TRUFFLEHOG_VERSION"
  sha256_download "https://github.com/trufflesecurity/trufflehog/releases/download/$TRUFFLEHOG_VERSION/$TRUFFLEHOG_ASSET" "$TRUFFLEHOG_SHA256" "$archive"
  if [[ ! -x "$dir/trufflehog" ]]; then
    rm -rf "$dir.new"
    mkdir "$dir.new"
    tar -xzf "$archive" -C "$dir.new"
    mv "$dir.new" "$dir"
  fi
  TRUFFLEHOG="$dir/trufflehog"
}

expect_finding() {
  local label=$1 expected_status=$2 expected_text=$3
  shift 3
  local output status
  set +e
  output=$("$@" 2>&1)
  status=$?
  set -e
  printf '%s\n' "$output"
  if [[ "$status" -ne "$expected_status" ]] || ! grep -Fq "$expected_text" <<<"$output"; then
    printf '::error::%s canary failed: status=%s expected=%s marker=%s\n' "$label" "$status" "$expected_status" "$expected_text"
    return 1
  fi
}

run_opengrep() {
  install_opengrep
  expect_finding OpenGrep 1 review-stack-opengrep-canary \
    "$OPENGREP" scan --error --config "$control/rules/opengrep/starter.yml" "$control/canaries/opengrep/positive.js"
  local -a excludes=()
  if [[ -n "${REVIEW_STACK_OPENGREP_EXCLUDES:-}" ]]; then
    excludes+=(--exclude "$REVIEW_STACK_OPENGREP_EXCLUDES")
  fi
  "$OPENGREP" scan --error --config "$control/rules/opengrep/starter.yml" "${excludes[@]}" "$scan_workspace"
}

run_gitleaks() {
  install_gitleaks
  expect_finding Gitleaks 1 review_stack_gitleaks_canary \
    "$GITLEAKS" dir --config "$control/config/gitleaks.toml" --no-banner --exit-code 1 --report-format json --report-path /dev/stdout "$control/canaries/gitleaks"
  local output status ignore_file="" config_file="$control/config/gitleaks.toml" config_temp=""
  # PR gate scans current files; weekly TruffleHog owns full-history verification.
  if [[ -n "${REVIEW_STACK_GITLEAKS_EXCLUDES:-}" ]]; then
    config_temp=$(mktemp)
    cat "$control/config/gitleaks.toml" >"$config_temp"
    printf '\n[allowlist]\npaths = [' >>"$config_temp"
    while IFS= read -r pattern || [[ -n "$pattern" ]]; do
      [[ -n "$pattern" ]] || continue
      printf "'''%s'''," "$pattern" >>"$config_temp"
    done <<<"$REVIEW_STACK_GITLEAKS_EXCLUDES"
    printf ']\n' >>"$config_temp"
    config_file="$config_temp"
  fi
  local -a ignore_args=()
  if [[ -f "$scan_workspace/.gitleaksignore" ]]; then
    ignore_file=$(mktemp)
    while IFS= read -r fingerprint || [[ -n "$fingerprint" ]]; do
      case "$fingerprint" in
        ""|\#*) printf '%s\n' "$fingerprint" >>"$ignore_file" ;;
        /*) printf '%s\n' "$fingerprint" >>"$ignore_file" ;;
        *) printf '%s/%s\n' "$scan_workspace" "$fingerprint" >>"$ignore_file" ;;
      esac
    done <"$scan_workspace/.gitleaksignore"
    ignore_args=(--gitleaks-ignore-path "$ignore_file")
  fi
  local -a gitleaks_args=(detect --source "$scan_workspace" --config "$config_file" "${ignore_args[@]}" --redact --no-banner --no-git --exit-code 1)
  set +e
  output=$("$GITLEAKS" "${gitleaks_args[@]}" 2>&1)
  status=$?
  set -e
  [[ -z "$ignore_file" ]] || rm -f "$ignore_file"
  [[ -z "$config_temp" ]] || rm -f "$config_temp"
  printf '%s\n' "$output"
  if [[ "$status" -eq 1 ]]; then
    printf '%s\n' 'Gitleaks found a candidate; PR gate blocked.' >&2
    return 1
  fi
  [[ "$status" -eq 0 ]] || {
    printf '::error::Gitleaks execution failed with status %s\n' "$status"
    return "$status"
  }
}

run_trivy() {
  install_trivy
  expect_finding Trivy 1 'Django' \
    "$TRIVY" fs --scanners vuln --severity HIGH,CRITICAL --exit-code 1 --skip-dirs node_modules "$control/canaries/trivy"
  "$TRIVY" fs --scanners vuln --severity HIGH,CRITICAL --exit-code 1 \
    --skip-dirs node_modules "$scan_workspace"
}

run_trufflehog() {
  install_trufflehog
  local report status
  report=$(mktemp)
  set +e
  # Scan the complete checked-out history without sending candidate secrets to live verifiers.
  # Keep both unverified and inconclusive results so disabling verification does not hide findings.
  "$TRUFFLEHOG" git "file://$scan_workspace" --no-verification --results=unverified,unknown --fail --json >"$report" 2>/dev/null
  status=$?
  set -e
  python3 - "$report" <<'PY'
import json
import sys

for line in open(sys.argv[1], encoding="utf-8"):
    try:
        finding = json.loads(line)
    except json.JSONDecodeError:
        continue
    git = (((finding.get("SourceMetadata") or {}).get("Data") or {}).get("Git") or {})
    print(json.dumps({
        "detector": finding.get("DetectorName"),
        "verified": finding.get("Verified"),
        "file": git.get("file"),
        "commit": git.get("commit"),
        "line": git.get("line"),
    }, sort_keys=True))
PY
  rm -f "$report"
  return "$status"
}

case "$toolset" in
pr)
  run_opengrep
  run_gitleaks
  run_trivy
  ;;
trufflehog)
  run_trufflehog
  ;;
*)
  printf '::error::Unknown review-stack toolset: %s\n' "$toolset"
  exit 2
  ;;
esac
