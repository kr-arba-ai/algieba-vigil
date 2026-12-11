#!/bin/sh
# Installs vigil-agent as a systemd service.
# Usage (as root, in a folder holding the binary and these files):
#   sh install.sh
# Keeps an existing /etc/vigil/agent.toml.
set -eu
here=$(cd "$(dirname "$0")" && pwd)

install -m 0755 "$here/vigil-agent" /usr/local/bin/vigil-agent
install -d -m 0750 /etc/vigil
if [ ! -f /etc/vigil/agent.toml ]; then
    install -m 0640 "$here/agent.toml.example" /etc/vigil/agent.toml
    echo "created /etc/vigil/agent.toml (edit server.url / sources if needed)"
fi
install -m 0644 "$here/vigil-agent.service" /etc/systemd/system/vigil-agent.service
systemctl daemon-reload
systemctl enable --now vigil-agent
systemctl --no-pager status vigil-agent | head -n 5
