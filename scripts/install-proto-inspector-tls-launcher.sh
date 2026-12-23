#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
desktop_dir="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
desktop_shortcut_dir="$(xdg-user-dir DESKTOP 2>/dev/null || printf '%s/Desktop' "$HOME")"
mkdir -p "$desktop_dir"
mkdir -p "$desktop_shortcut_dir"

python3 - "$root/scripts/launch-proto-inspector-tls.sh" "$root/dist/proto-inspector-1.0.0/icons/icon-128.png" "$desktop_dir/proto-inspector-tls.desktop" "$desktop_shortcut_dir/Proto Inspector TLS Test.desktop" <<'PY'
import ast
import subprocess
import sys

launcher, icon, destination, shortcut = sys.argv[1:]

def quote(value):
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%") + '"'

contents = "\n".join([
    "[Desktop Entry]",
    "Type=Application",
    "Name=Proto Inspector TLS Test",
    "Comment=Open Proto Inspector with temporary local TLS key logging",
    f"Exec={quote(launcher)}",
    f"TryExec={launcher}",
    f"Icon={icon}",
    "Terminal=true",
    "Categories=Development;",
    "StartupNotify=true",
    "",
])
with open(destination, "w", encoding="utf-8") as handle:
    handle.write(contents)
with open(shortcut, "w", encoding="utf-8") as handle:
    handle.write(contents)

try:
    current = subprocess.check_output(["gsettings", "get", "org.cinnamon", "favorite-apps"], text=True)
    favorites = ast.literal_eval(current)
    if "proto-inspector-tls.desktop" not in favorites:
        favorites.append("proto-inspector-tls.desktop")
        subprocess.run(["gsettings", "set", "org.cinnamon", "favorite-apps", repr(favorites)], check=True)
except (OSError, subprocess.CalledProcessError, ValueError, SyntaxError):
    pass
PY

chmod 644 "$desktop_dir/proto-inspector-tls.desktop"
chmod 755 "$desktop_shortcut_dir/Proto Inspector TLS Test.desktop"
gio set "$desktop_shortcut_dir/Proto Inspector TLS Test.desktop" metadata::trusted true 2>/dev/null || true
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$desktop_dir" >/dev/null 2>&1 || true
fi
echo "Installed Proto Inspector TLS launcher in $desktop_dir"
echo "Created a desktop shortcut at $desktop_shortcut_dir/Proto Inspector TLS Test.desktop"
