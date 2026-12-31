#!/bin/sh
set -eu
export LC_ALL=C LANGUAGE=C

fail() { printf '%s\n' "$*" >&2; exit 1; }

if [ "$(uname -s)" != Linux ]; then
    fail 'Server firewall management requires a Linux server running UFW.'
fi

ufw=
for candidate in /usr/sbin/ufw /sbin/ufw /usr/bin/ufw; do
    if [ -x "$candidate" ]; then ufw=$candidate; break; fi
done
[ -n "$ufw" ] || fail 'UFW is unavailable on the selected server.'

firewall() {
    if [ "$(id -u)" -eq 0 ]; then
        "$ufw" "$@"
    else
        sudo -n -- "$ufw" "$@"
    fi
}

operation=${1:-}
case "$operation" in
    list)
        [ "$#" -eq 1 ] || fail 'Invalid firewall request.'
        firewall status verbose
        printf '\n=== ENCSHIELD UFW RULES ===\n'
        firewall show added
        exit
        ;;
    add|remove) [ "$#" -eq 7 ] || fail 'Invalid firewall request.' ;;
    *) fail 'Unknown server firewall action.' ;;
esac

action=$2 direction=$3 protocol=$4 port=$5 peer=$6 tag=$7
case "$action" in allow|deny) ;; *) fail 'Invalid rule action.' ;; esac
case "$direction" in in|out) ;; *) fail 'Invalid rule direction.' ;; esac
case "$protocol" in tcp|udp) ;; *) fail 'Invalid rule protocol.' ;; esac
case "$port" in ''|*[!0-9]*) fail 'Invalid rule port.' ;; esac
[ "${#port}" -le 5 ] && [ "$port" -ge 1 ] && [ "$port" -le 65535 ] || fail 'Invalid rule port.'
case "$peer" in any) ;; ''|*[!0-9a-f:./]*) fail 'Invalid peer address.' ;; esac
rule_id=${tag#encshield-v1:}
rule_id=${rule_id%%:*}
case "$rule_id" in ''|*[!a-f0-9]*) fail 'Invalid rule ID.' ;; esac
[ "${#rule_id}" -eq 32 ] &&
    [ "$tag" = "encshield-v1:$rule_id:$action:$direction:$protocol:$port:$peer" ] || fail 'Invalid managed rule.'

read -r client_ip client_port server_ip ssh_port extra <<EOF
${SSH_CONNECTION:-}
EOF
case "$client_port:$ssh_port" in
    :*|*:|*[!0-9:]*) fail 'Could not verify the current SSH connection. No firewall change was made.' ;;
esac
[ -n "$client_ip" ] && [ -n "$server_ip" ] && [ -z "$extra" ] ||
    fail 'Could not verify the current SSH connection. No firewall change was made.'
if [ "$protocol" = tcp ] && {
    { [ "$direction" = in ] && [ "$port" -eq "$ssh_port" ]; } ||
    { [ "$direction" = out ] && [ "$port" -eq "$client_port" ]; }
}; then
    fail 'This rule uses a port in the active SSH connection. Change it from the server console.'
fi

if [ "$direction" = in ]; then
    set -- "$action" in proto "$protocol" from "$peer" to any port "$port" comment "$tag"
else
    set -- "$action" out proto "$protocol" from any to "$peer" port "$port" comment "$tag"
fi

has_rule() {
    # show added quotes the comment. Match the entire tag, including the rule fields.
    rules=$(firewall show added) || fail 'Could not read the configured UFW rules.'
    printf '%s\n' "$rules" | grep -Fq " comment '$tag'"
}

if [ "$operation" = add ]; then
    # UFW's prepend leaves the comment on an existing equivalent rule intact.
    firewall prepend "$@"
    has_rule || fail 'UFW did not add this rule. Check for an existing equivalent rule.'
else
    has_rule || fail 'This EncShield rule is no longer present. Reload the server rules.'
    firewall --force delete "$@"
    if has_rule; then fail 'UFW still reports this rule. Reload the server rules.'; fi
fi
