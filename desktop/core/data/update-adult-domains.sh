#!/bin/sh
# Regenerates adult-domains.txt from Sinfonietta's pornography hosts list (MIT).
set -eu
cd "$(dirname "$0")"
url=https://raw.githubusercontent.com/StevenBlack/hosts/master/extensions/porn/sinfonietta/hosts
hosts=$(mktemp)
trap 'rm -f "$hosts"' EXIT
curl -fsSL "$url" -o "$hosts"
{
    sed -n '1,/^$/p' adult-domains.txt
    grep -v '^#' "$hosts" | awk '$1=="0.0.0.0"{print tolower($2)}' | sed -E 's/^(www\.)+//' | grep -E '^[a-z0-9.-]+\.[a-z0-9-]+$' | sort -u
} > adult-domains.txt.new
mv adult-domains.txt.new adult-domains.txt
wc -l adult-domains.txt
