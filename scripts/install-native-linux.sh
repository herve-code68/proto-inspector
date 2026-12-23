#!/usr/bin/env bash
set -euo pipefail
if [[ $# -ne 2 ]]; then echo "Usage: $0 <chrome|chromium|chrome-for-testing> <extension-id>" >&2; exit 2; fi
browser="$1"; extension_id="$2"
if [[ "$browser" != chrome && "$browser" != chromium && "$browser" != chrome-for-testing ]]; then echo "Browser must be chrome, chromium, or chrome-for-testing" >&2; exit 2; fi
if [[ ! "$extension_id" =~ ^[a-p]{32}$ ]]; then echo "Extension ID must be 32 lowercase letters a-p (from chrome://extensions)" >&2; exit 2; fi
root="$(cd "$(dirname "$0")/.." && pwd)"
install_dir="$HOME/.local/lib/proto-inspector"
config_name=google-chrome
[[ "$browser" == chromium ]] && config_name=chromium
[[ "$browser" == chrome-for-testing ]] && config_name=google-chrome-for-testing
manifest_dir="$HOME/.config/${config_name}/NativeMessagingHosts"
mkdir -p "$install_dir" "$manifest_dir"
(cd "$root/native/netmon" && go build -trimpath -o "$install_dir/proto-inspector-netmon" .)
python3 - "$install_dir/proto-inspector-netmon" "$extension_id" "$manifest_dir/com.proto_inspector.netmon.json" <<'PY'
import json,sys
with open(sys.argv[3],"w") as f:
 json.dump({"name":"com.proto_inspector.netmon","description":"Proto Inspector native network metadata monitor","path":sys.argv[1],"type":"stdio","allowed_origins":["chrome-extension://"+sys.argv[2]+"/"]},f,indent=2)
 f.write("\n")
PY
chmod 755 "$install_dir/proto-inspector-netmon"
echo "Installed native host at $install_dir/proto-inspector-netmon"
echo "Registered manifest at $manifest_dir/com.proto_inspector.netmon.json"
echo "Packet capture requires CAP_NET_RAW; grant it with: sudo setcap cap_net_raw+ep '$install_dir/proto-inspector-netmon'"
echo "Restart Chrome/Chromium and reload the extension after granting the capability."
