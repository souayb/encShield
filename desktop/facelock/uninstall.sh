#!/bin/bash
# Removes the FaceLock LaunchAgent and stops the monitor. Keeps code, models and enrolled faces.
# Add --remove-face-data to also delete your enrolled faces (people/ and owner.npy).
root="$(cd "$(dirname "$0")" && pwd)"
label="com.desktopanalyser.facelock"
launchctl bootout "gui/$(id -u)/$label" 2>/dev/null || true
rm -f "$HOME/Library/LaunchAgents/$label.plist" "$HOME/Desktop/FaceLock Emergency Stop.command"
pkill -f "$root/facelock.py run" 2>/dev/null || true
if [ "${1:-}" = "--remove-face-data" ]; then
  rm -rf "$root/people" "$root/owner.npy" "$root/training.json"
  echo "Face data deleted."
fi
echo "FaceLock removed from login and stopped."
