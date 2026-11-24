#!/bin/sh
set -eu

if [ "$#" -ne 2 ]; then
    echo 'Usage: sudo sh install-wazuh-agent.sh <manager-address> <agent-name>' >&2
    exit 2
fi
manager=$1
agent=$2
case "$manager" in ''|*[!a-zA-Z0-9_.:-]*) echo 'Invalid manager address' >&2; exit 2 ;; esac
case "$agent" in ''|*[!a-zA-Z0-9_.:-]*) echo 'Invalid agent name' >&2; exit 2 ;; esac
if [ "$(id -u)" -ne 0 ]; then echo 'Run this Debian/Ubuntu installer as root' >&2; exit 2; fi
if dpkg-query -W -f='${Status}' wazuh-agent 2>/dev/null | grep -q 'install ok installed'; then
    if awk -v name="$agent" '$2 == name {found=1} END {exit !found}' /var/ossec/etc/client.keys 2>/dev/null; then
        systemctl enable --now wazuh-agent
        echo 'Wazuh is already enrolled for this server.'
        exit 0
    fi
    echo 'A Wazuh agent is already installed. Use its existing enrollment or update its configuration manually.' >&2
    exit 1
fi

key=$(mktemp)
trap 'rm -f -- "$key"' EXIT
fingerprint() { gpg --batch --show-keys --with-colons "$1" | awk -F: '$1 == "fpr" { print $10; exit }'; }
expected='0DCFCA5547B19D2A6099506096B3EE5F29111145'
keyring=/usr/share/keyrings/wazuh.gpg
source=/etc/apt/sources.list.d/wazuh.list
entry='deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main'
if [ -e "$source" ]; then
    grep -Fxq "$entry" "$source" || { echo 'An existing Wazuh repository configuration differs' >&2; exit 1; }
fi
if [ -e "$keyring" ]; then
    [ "$(fingerprint "$keyring")" = "$expected" ] || { echo 'An existing Wazuh package signing key differs' >&2; exit 1; }
else
    curl --proto '=https' --fail --silent --show-error --max-time 60 https://packages.wazuh.com/key/GPG-KEY-WAZUH -o "$key"
    [ "$(fingerprint "$key")" = "$expected" ] || { echo 'Unexpected Wazuh package signing key' >&2; exit 1; }
    gpg --batch --dearmor -o "$keyring" "$key"
    chmod 0644 "$keyring"
fi
if [ ! -e "$source" ]; then printf '%s\n' "$entry" > "$source"; fi
apt-get update -o "Dir::Etc::sourcelist=$source" -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0
WAZUH_MANAGER="$manager" WAZUH_REGISTRATION_SERVER="$manager" WAZUH_AGENT_NAME="$agent" DEBIAN_FRONTEND=noninteractive apt-get install -y 'wazuh-agent=4.14.10-1'
systemctl enable --now wazuh-agent
