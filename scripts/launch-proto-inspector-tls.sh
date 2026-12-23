#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
chrome="${CHROME_FOR_TESTING:-$HOME/.local/opt/chrome-for-testing/chrome-linux64/chrome}"
extension="${PROTO_INSPECTOR_EXTENSION_DIR:-$root/dist/proto-inspector-1.0.0}"
profile="${PROTO_INSPECTOR_TLS_PROFILE:-$HOME/.local/share/proto-inspector/tls-profile}"
extension_id="${PROTO_INSPECTOR_EXTENSION_ID:-jmknepalabkpnbhbbhehnefbpogfpbmj}"
runtime_dir="${XDG_RUNTIME_DIR:-/dev/shm}"
if [[ ! -d "$runtime_dir" || ! -w "$runtime_dir" ]]; then runtime_dir="${TMPDIR:-/tmp}"; fi

if [[ ! -x "$chrome" ]]; then
  echo "Chrome for Testing was not found at: $chrome" >&2
  echo "Set CHROME_FOR_TESTING to its executable path." >&2
  exit 1
fi
if [[ ! -f "$extension/manifest.json" ]]; then
  echo "Built extension not found at: $extension" >&2
  echo "Run npm run build first or set PROTO_INSPECTOR_EXTENSION_DIR." >&2
  exit 1
fi
if [[ ! "$extension_id" =~ ^[a-p]{32}$ ]]; then
  echo "The extension manifest must contain its stable key so Chrome keeps the installed extension ID." >&2
  exit 1
fi

mkdir -p "$profile"
chmod 700 "$profile"
exec 9>"$profile/.proto-inspector-launch.lock"
if ! flock -n 9; then
  echo "Another Proto Inspector TLS launcher already owns this profile." >&2
  exit 1
fi
if [[ -e "$profile/SingletonLock" ]]; then
  echo "Chrome is already using the TLS profile at: $profile" >&2
  echo "Close that Chrome window before launching it again." >&2
  exit 1
fi
keylog_dir="$(mktemp -d "$runtime_dir/proto-inspector-tls.XXXXXX")"
chmod 700 "$keylog_dir"
keylog="$keylog_dir/ssl-keys.log"
: > "$keylog"
chmod 600 "$keylog"
native_manifest_dir="$profile/NativeMessagingHosts"
mkdir -p "$native_manifest_dir"
python3 - "$HOME/.local/lib/proto-inspector/proto-inspector-netmon" "$extension_id" "$native_manifest_dir/com.proto_inspector.netmon.json" <<'PY'
import json,os,sys
host,extension_id,target=sys.argv[1:]
if not os.path.isfile(host):
    raise SystemExit(f"Native monitor is not installed: {host}")
with open(target,"w") as f:
    json.dump({"name":"com.proto_inspector.netmon","description":"Proto Inspector native network metadata monitor","path":host,"type":"stdio","allowed_origins":["chrome-extension://"+extension_id+"/"]},f,indent=2)
    f.write("\n")
os.chmod(target,0o600)
PY
cleanup() { rm -rf -- "$keylog_dir"; }
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

export PROTO_INSPECTOR_TLS_KEYLOG="$keylog"
echo "Starting a dedicated Chrome for Testing profile with local TLS key logging."
echo "The key log is private and will be deleted when this browser exits."
echo "This browser profile is separate; sign in here if your test page requires it."
echo "Native host registered in this profile: $native_manifest_dir/com.proto_inspector.netmon.json"
if [[ $# -eq 0 ]]; then set -- about:blank; fi
"$chrome" \
  --no-first-run \
  --no-default-browser-check \
  --ssl-key-log-file="$keylog" \
  --user-data-dir="$profile" \
  --load-extension="$extension" \
  "$@"
