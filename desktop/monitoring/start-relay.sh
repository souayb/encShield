#!/bin/sh
# Makes the hub's receivers available on an agent host's loopback through reverse SSH tunnels,
# and reconnects whenever SSH drops. The macOS and Linux counterpart of start-relay.ps1.
#
#   start-relay.sh user@host [--prometheus-port 19090] [--loki-port 13100]
#   start-relay.sh user@host --wazuh-only      # forwards 1514 and 1515 for the Wazuh agent
set -u

usage() { echo "Usage: $0 user@host [--prometheus-port N] [--loki-port N] [--wazuh-only]" >&2; exit 2; }

[ $# -ge 1 ] || usage
agent_host=$1
shift
if ! printf '%s' "$agent_host" | grep -Eq '^[a-zA-Z0-9][a-zA-Z0-9_.-]*@[a-zA-Z0-9][a-zA-Z0-9_.:-]*$'; then
    echo "Invalid SSH destination: $agent_host" >&2
    exit 2
fi

prometheus_port=19090
loki_port=13100
wazuh_only=false
while [ $# -gt 0 ]; do
    case "$1" in
        --prometheus-port) [ $# -ge 2 ] || usage; prometheus_port=$2; shift 2 ;;
        --loki-port) [ $# -ge 2 ] || usage; loki_port=$2; shift 2 ;;
        --wazuh-only) wazuh_only=true; shift ;;
        *) usage ;;
    esac
done

if [ "$wazuh_only" = true ]; then
    ports="1514 1515"
else
    ports="$prometheus_port $loki_port"
fi

set -- -N -T -o BatchMode=yes -o ConnectTimeout=6 -o StrictHostKeyChecking=yes -o ExitOnForwardFailure=yes \
    -o ServerAliveInterval=15 -o ServerAliveCountMax=3
for port in $ports; do
    case "$port" in '' | *[!0-9]*) echo "Invalid port: $port" >&2; exit 2 ;; esac
    if [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then echo "Invalid port: $port" >&2; exit 2; fi
    set -- "$@" -R "127.0.0.1:$port:127.0.0.1:$port"
done

while true; do
    ssh "$@" "$agent_host"
    echo "Relay to $agent_host closed (SSH exit $?). Retrying in 10 seconds."
    sleep 10
done
