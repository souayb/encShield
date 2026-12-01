#!/bin/sh
set -eu

id=$1
metrics_port=$2
logs_port=$3
case "$id" in ''|*[!a-z0-9-]*) exit 2 ;; esac
case "$metrics_port$logs_port" in ''|*[!0-9]*) exit 2 ;; esac
. /etc/os-release
case "${ID:-}" in debian|ubuntu) ;; *) echo 'Automatic Alloy setup supports Debian and Ubuntu.' >&2; exit 1 ;; esac
config=/etc/alloy/config.alloy
metrics="http://127.0.0.1:$metrics_port/api/v1/write"
logs="http://127.0.0.1:$logs_port/loki/api/v1/push"

if dpkg-query -W -f='${Status}' alloy 2>/dev/null | grep -q 'install ok installed'; then
    if ! grep -Eq "replacement[[:space:]]*=[[:space:]]*\"$id\"" "$config" || ! grep -Fq "$metrics" "$config" || ! grep -Fq "$logs" "$config"; then
        if ! cmp -s "$config" "$config.encshield-before"; then
            echo 'An existing Alloy configuration uses a different server ID or destination. Review it before onboarding.' >&2
            exit 1
        fi
    else
        systemctl enable --now alloy >&2
        echo 'Alloy is already configured for this server.'
        exit 0
    fi
else
    if [ -e "$config" ]; then echo 'Review the existing Alloy configuration before installing.' >&2; exit 1; fi
    keyring=/etc/apt/keyrings/encshield-grafana.asc
    source=/etc/apt/sources.list.d/encshield-grafana.list
    if ! grep -Rqs 'apt.grafana.com' /etc/apt/sources.list /etc/apt/sources.list.d; then
        install -d -m 0755 /etc/apt/keyrings
        key=$(mktemp)
        trap 'rm -f -- "$key"' EXIT
        curl --proto '=https' -fsS --max-time 30 https://apt.grafana.com/gpg-full.key -o "$key"
        install -m 0644 "$key" "$keyring"
        printf 'deb [signed-by=%s] https://apt.grafana.com stable main\n' "$keyring" > "$source"
    fi
    apt-get update -o Acquire::Retries=1 -o Acquire::https::Timeout=20 >&2
    DEBIAN_FRONTEND=noninteractive apt-get install -y alloy >&2
    if [ -f "$config" ]; then cp -p -n -- "$config" "$config.encshield-before"; fi
fi

temporary=$(mktemp -d /etc/alloy/.encshield.XXXXXXXX)
trap 'rm -f -- "$temporary/config.alloy"; rmdir -- "$temporary"' EXIT
cat > "$temporary/config.alloy" <<EOF
// Managed by EncShield
prometheus.exporter.unix "host" {}
discovery.relabel "host" {
  targets = prometheus.exporter.unix.host.targets
  rule {
    target_label = "instance"
    replacement = "$id"
  }
  rule {
    target_label = "job"
    replacement = "node"
  }
}
prometheus.scrape "host" {
  targets = discovery.relabel.host.output
  forward_to = [prometheus.remote_write.central.receiver]
  scrape_interval = "15s"
}
prometheus.remote_write "central" {
  endpoint {
    url = "$metrics"
  }
}
loki.relabel "journal" {
  forward_to = []
  rule {
    source_labels = ["__journal__systemd_unit"]
    target_label = "unit"
  }
}
loki.source.journal "system" {
  max_age = "1h"
  labels = { instance = "$id", job = "journal" }
  relabel_rules = loki.relabel.journal.rules
  forward_to = [loki.write.central.receiver]
}
loki.write "central" {
  endpoint {
    url = "$logs"
  }
}
EOF
alloy validate "$temporary/config.alloy" >&2
if [ -f "$config" ]; then cp -p -n -- "$config" "$config.encshield-before"; fi
chmod 0644 "$temporary/config.alloy"
mv -f -- "$temporary/config.alloy" "$config"
if getent group systemd-journal >/dev/null && id alloy >/dev/null 2>&1; then
    usermod -a -G systemd-journal alloy
fi
if ! systemctl enable alloy >&2 || ! systemctl restart alloy >&2; then
    if [ -f "$config.encshield-before" ]; then cp -p -- "$config.encshield-before" "$config"; systemctl restart alloy >&2 || true; fi
    exit 1
fi
echo 'Alloy installed and started.'
