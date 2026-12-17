#!/bin/sh
set -eu

id=$1
metrics_port=$2
logs_port=$3
mode=${4:-install}
case "$id" in ''|*[!a-z0-9-]*) exit 2 ;; esac
case "$metrics_port$logs_port" in ''|*[!0-9]*) exit 2 ;; esac
. /etc/os-release
case "${ID:-}" in debian|ubuntu) ;; *) echo 'Automatic Alloy setup supports Debian and Ubuntu.' >&2; exit 1 ;; esac
config=/etc/alloy/config.alloy
metrics="http://127.0.0.1:$metrics_port/api/v1/write"
logs="http://127.0.0.1:$logs_port/loki/api/v1/push"

package_installed() {
    dpkg-query -W -f='${Status}' alloy 2>/dev/null | grep -q 'install ok installed'
}

matches_configuration() {
    [ -r "$config" ] &&
        grep -Eq "^[[:space:]]*replacement[[:space:]]*=[[:space:]]*\"$id\"[[:space:]]*$" "$config" &&
        grep -Fq "$metrics" "$config" &&
        grep -Fq "$logs" "$config"
}

render_configuration() {
    cat <<EOF
// Managed by EncShield
prometheus.exporter.unix "host" {}
discovery.relabel "host" {
  targets = prometheus.exporter.unix.host.targets
  rule {
    target_label = "instance"
    replacement = "$1"
  }
  rule {
    target_label = "job"
    replacement = "node"
  }
}
prometheus.scrape "host" {
  targets = discovery.relabel.host.output
  forward_to = [prometheus.remote_write.${2}.receiver]
  scrape_interval = "15s"
}
prometheus.remote_write "$2" {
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
  labels = { instance = "$1", job = "journal" }
  relabel_rules = loki.relabel.journal.rules
  forward_to = [loki.write.${2}.receiver]
}
loki.write "$2" {
  endpoint {
    url = "$logs"
  }
}
EOF
}

normalized_configuration() {
    sed '/^[[:space:]]*\/\//d; /^[[:space:]]*$/d' | alloy fmt - 2>/dev/null
}

legacy_instance() {
    sed -nE 's/^[[:space:]]*labels[[:space:]]*=[[:space:]]*\{[[:space:]]*instance[[:space:]]*=[[:space:]]*"([a-z0-9][a-z0-9-]{0,62})",[[:space:]]*job[[:space:]]*=[[:space:]]*"journal"[[:space:]]*\}[[:space:]]*$/\1/p' "$config"
}

isolated_write_component() {
    printf 'central_'
    printf '%s' "$1" | tr '-' '_'
}

# Older EncShield configurations have the same topology with different spacing
# or comments. A full formatted comparison preserves custom configurations.
matches_known_template() {
    previous=$1
    case "$previous" in ''|*[!a-z0-9-]*) return 1 ;; esac
    live=$(normalized_configuration < "$config") || return 1
    [ -n "$live" ] || return 1
    standard=$(render_configuration "$previous" central | normalized_configuration) || return 1
    if [ "$live" = "$standard" ]; then return 0; fi
    isolated=$(render_configuration "$previous" "$(isolated_write_component "$previous")" | normalized_configuration) || return 1
    [ "$live" = "$isolated" ]
}

case "$mode" in
    verify)
        if ! package_installed; then echo 'The Alloy package is missing.' >&2; exit 1; fi
        if ! systemctl is-active --quiet alloy; then echo 'The Alloy service is inactive.' >&2; exit 1; fi
        if ! matches_configuration; then echo 'Alloy has a different server ID or receiver configuration.' >&2; exit 1; fi
        echo "Alloy is active with the expected instance and receivers for $id."
        exit 0
        ;;
    install) ;;
    *) exit 2 ;;
esac

write_component=central
if package_installed; then
    if ! matches_configuration; then
        previous_id=$(legacy_instance 2>/dev/null || :)
        if [ "$previous_id" != "$id" ] && matches_known_template "$previous_id"; then
            # Use a new writer WAL so samples tagged with the old ID stay isolated.
            write_component=$(isolated_write_component "$id")
            echo "Updating the EncShield configuration from $previous_id to $id."
        elif ! cmp -s "$config" "$config.encshield-before"; then
            echo 'An existing Alloy configuration uses a different server ID or destination. Review it before onboarding.' >&2
            exit 1
        fi
    else
        systemctl enable --now alloy >&2
        systemctl is-active --quiet alloy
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
trap 'rm -f -- "$temporary/config.alloy" "$temporary/previous.alloy"; rmdir -- "$temporary"' EXIT
if [ -f "$config" ]; then cp -p -- "$config" "$temporary/previous.alloy"; fi
render_configuration "$id" "$write_component" > "$temporary/config.alloy"
alloy validate "$temporary/config.alloy" >&2
if [ -f "$config" ]; then cp -p -n -- "$config" "$config.encshield-before"; fi
chmod 0644 "$temporary/config.alloy"
mv -f -- "$temporary/config.alloy" "$config"
if getent group systemd-journal >/dev/null && id alloy >/dev/null 2>&1; then
    usermod -a -G systemd-journal alloy
fi
if ! systemctl enable alloy >&2 || ! systemctl restart alloy >&2 || ! systemctl is-active --quiet alloy; then
    if [ -f "$temporary/previous.alloy" ]; then cp -p -- "$temporary/previous.alloy" "$config"; systemctl restart alloy >&2 || true; fi
    exit 1
fi
echo 'Alloy installed and started.'
