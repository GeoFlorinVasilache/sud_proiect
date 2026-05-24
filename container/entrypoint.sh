#!/usr/bin/env bash
set -u

APK_PATH="${APK_PATH:-/workspace/input.apk}"
WORK_DIR="${WORK_DIR:-/workspace/work}"
OUTPUT_DIR="${OUTPUT_DIR:-/workspace/output}"
RULES_DIR="${RULES_DIR:-/opt/droidtriage/rules}"
DROIDTRIAGE_HOME="${DROIDTRIAGE_HOME:-/workspace/home}"

export HOME="$DROIDTRIAGE_HOME"
export XDG_CONFIG_HOME="$DROIDTRIAGE_HOME/.config"
export XDG_DATA_HOME="$DROIDTRIAGE_HOME/.local/share"
export XDG_CACHE_HOME="$DROIDTRIAGE_HOME/.cache"

mkdir -p "$OUTPUT_DIR" "$HOME" "$XDG_CONFIG_HOME" "$XDG_DATA_HOME" "$XDG_CACHE_HOME"

if [[ ! -f "$APK_PATH" ]]; then
  echo "APK file not found at $APK_PATH" >&2
  exit 2
fi

/opt/droidtriage/container/decompile.sh "$APK_PATH" "$WORK_DIR"
DECOMPILE_EXIT=$?

if [[ "$DECOMPILE_EXIT" -ne 0 ]]; then
  echo "Decompilation completed with errors. A partial report will still be generated." >&2
fi

python3 /opt/droidtriage/container/scan.py \
  --apk "$APK_PATH" \
  --workdir "$WORK_DIR" \
  --rules-dir "$RULES_DIR" \
  --output "$OUTPUT_DIR/results.json"
