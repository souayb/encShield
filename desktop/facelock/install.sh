#!/bin/bash
# FaceLock installer for macOS: a private Python environment, the two face models, and a
# per-user LaunchAgent that starts the monitor at login. No admin rights needed.
# Usage:  bash install.sh
set -euo pipefail
root="$(cd "$(dirname "$0")" && pwd)"
label="com.desktopanalyser.facelock"
agent="$HOME/Library/LaunchAgents/$label.plist"
venv="$root/.venv"

# Any Python 3.9+; a private venv avoids "externally managed" errors from Homebrew's Python.
py=""
for candidate in /opt/homebrew/bin/python3 /usr/local/bin/python3 "$(command -v python3 || true)" /usr/bin/python3; do
  if [ -n "$candidate" ] && [ -x "$candidate" ] && "$candidate" -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2>/dev/null; then
    py="$candidate"; break
  fi
done
if [ -z "$py" ]; then
  echo "Python 3 not found. Install it with: xcode-select --install   (or: brew install python)" >&2
  exit 1
fi

if [ ! -x "$venv/bin/python" ]; then
  echo "Creating FaceLock's Python environment..."
  "$py" -m venv "$venv"
fi
echo "Installing Python packages..."
"$venv/bin/python" -m pip install --quiet --disable-pip-version-check --upgrade pip >/dev/null 2>&1 || true
"$venv/bin/python" -m pip install --quiet --disable-pip-version-check -r "$root/requirements.txt"

mkdir -p "$root/models"
download() {
  local name="$1" url="$2" dest="$root/models/$1"
  if [ ! -f "$dest" ] || [ "$(stat -f %z "$dest")" -lt 102400 ]; then
    echo "Downloading $name..."
    curl -fsSL "$url" -o "$dest"
  fi
}
download face_detection_yunet_2023mar.onnx https://github.com/opencv/opencv_zoo/raw/main/models/face_detection_yunet/face_detection_yunet_2023mar.onnx
download face_recognition_sface_2021dec.onnx https://github.com/opencv/opencv_zoo/raw/main/models/face_recognition_sface/face_recognition_sface_2021dec.onnx

if [ ! -f "$root/owner.npy" ] && ! ls "$root"/people/*/*.npy >/dev/null 2>&1; then
  echo "Warning: nobody is enrolled yet. Add yourself in Desktop Analyser > FaceLock (Allowed people), then press Start there." >&2
  exit 0
fi

echo "Registering LaunchAgent '$label' (runs at your login)..."
mkdir -p "$HOME/Library/LaunchAgents"
# plistlib escapes the paths, whatever characters the folder name has.
"$venv/bin/python" - "$agent" "$label" "$venv/bin/python" "$root" <<'PY'
import plistlib, sys
agent, label, python, root = sys.argv[1:]
with open(agent, "wb") as f:
    plistlib.dump({
        "Label": label,
        "ProgramArguments": [python, f"{root}/facelock.py", "run"],
        "WorkingDirectory": root,
        "RunAtLoad": True,
        "KeepAlive": {"SuccessfulExit": False},  # restart after a crash, not after a clean exit
        "ThrottleInterval": 60,
        "ProcessType": "Interactive",
        "StandardOutPath": f"{root}/launchd.log",
        "StandardErrorPath": f"{root}/launchd.log",
    }, f)
PY
uid="$(id -u)"
launchctl enable "gui/$uid/$label"            # in case emergency-stop disabled it
launchctl bootout "gui/$uid/$label" 2>/dev/null || true
launchctl bootstrap "gui/$uid" "$agent"

# Desktop shortcut to the emergency stop, like the Windows installer.
chmod +x "$root/emergency-stop.command" "$root/uninstall.sh" 2>/dev/null || true
ln -sf "$root/emergency-stop.command" "$HOME/Desktop/FaceLock Emergency Stop.command" 2>/dev/null || true

echo "FaceLock installed and running. Log: $root/facelock.log"
echo "The first time it starts, macOS asks whether Python may use the camera: allow it in"
echo "System Settings > Privacy & Security > Camera if the prompt doesn't appear."
