#!/usr/bin/env bash
set -u

APK_PATH="${1:-/workspace/input.apk}"
WORK_DIR="${2:-/workspace/work}"
LOG_DIR="$WORK_DIR/logs"

rm -rf "$WORK_DIR"
mkdir -p "$WORK_DIR/apktool" "$WORK_DIR/jadx" "$WORK_DIR/framework" "$LOG_DIR"

run_tool() {
  local name="$1"
  shift
  local log_file="$LOG_DIR/$name.log"
  local exit_file="$LOG_DIR/$name.exit"

  {
    echo "Tool: $name"
    echo "Started: $(date -u +"%Y-%m-%dT%H:%M:%SZ")"
    echo "Command: $*"
    echo
  } > "$log_file"

  "$@" >> "$log_file" 2>&1
  local code=$?
  echo "$code" > "$exit_file"
  echo >> "$log_file"
  echo "Exit code: $code" >> "$log_file"

  return "$code"
}

run_tool "apktool" apktool d -f "$APK_PATH" -o "$WORK_DIR/apktool" --frame-path "$WORK_DIR/framework"
APKTOOL_EXIT=$?

run_tool "jadx" jadx --no-res -d "$WORK_DIR/jadx" "$APK_PATH"
JADX_EXIT=$?

if [[ "$APKTOOL_EXIT" -ne 0 && "$JADX_EXIT" -ne 0 ]]; then
  exit 20
fi

exit 0
