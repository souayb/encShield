#!/bin/bash
# FaceLock EMERGENCY STOP (double-click in Finder): stops the monitor and disables start-at-login.
# Turn it back on later with:  bash install.sh   (in this folder)
root="$(cd "$(dirname "$(readlink "$0" || echo "$0")")" && pwd)"
label="com.desktopanalyser.facelock"
uid="$(id -u)"
launchctl bootout "gui/$uid/$label" 2>/dev/null
launchctl disable "gui/$uid/$label" 2>/dev/null
pkill -f "facelock.py run" 2>/dev/null
echo "FaceLock stopped and disabled at login."
echo "To turn it back on, run install.sh in $root"
read -r -n 1 -p "Press any key to close..."
