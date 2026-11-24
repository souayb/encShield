#!/bin/sh
set -eu
dir=/var/ossec/api/configuration/ssl
install -d -o wazuh -g wazuh -m 0750 "$dir"
install -o wazuh -g wazuh -m 0644 /etc/ssl/filebeat.pem "$dir/server.crt"
install -o wazuh -g wazuh -m 0640 /etc/ssl/filebeat.key "$dir/server.key"
