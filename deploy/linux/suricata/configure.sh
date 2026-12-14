#!/bin/sh
# Configures the Ubuntu suricata package as a Vigil sensor on this host.
# Always starts from the package's original suricata.yaml (kept as
# suricata.yaml.dist), so running it again gives the same result.
#
#   sudo ./configure.sh <interface> <home_net>
#   sudo ./configure.sh ens3 198.51.100.128/32
#
# - HOME_NET: the hosts this sensor protects. Using only this host's own
#   address makes other lab VMs "external", so ET rules written for
#   outside attackers fire for them too.
# - af-packet on <interface>, skipping flannel VXLAN (udp 8472) and the
#   agent's own traffic to vigil-server (tcp 7514).
# - eve.json without flow and stats records, to keep the volume down.
# Then fetches ET Open rules, tests the config and restarts suricata.
set -eu
IFACE=${1:?usage: configure.sh <interface> <home_net>}
HOME_NET=${2:?usage: configure.sh <interface> <home_net>}
Y=/etc/suricata/suricata.yaml

[ -f "$Y.dist" ] || cp -p "$Y" "$Y.dist"
cp -p "$Y.dist" "$Y"

sed -i "0,/^    HOME_NET: .*/s##    HOME_NET: \"[$HOME_NET]\"#" "$Y"
sed -i "0,/^  - interface: eth0\$/s##  - interface: $IFACE\n    bpf-filter: \"not (udp port 8472) and not (tcp port 7514)\"#" "$Y"
# Comment out the eve "stats" block (it runs up to "- flow"), then "- flow".
sed -i '/^        - stats:$/,/^        - flow$/{/^        - flow$/!s/^/#/}' "$Y"
sed -i 's/^        - flow$/        #- flow/' "$Y"

grep -q "HOME_NET: \"\[$HOME_NET\]\"" "$Y" || { echo "HOME_NET edit failed" >&2; exit 1; }
grep -q "^  - interface: $IFACE\$" "$Y" || { echo "interface edit failed" >&2; exit 1; }

suricata-update --no-test -q
suricata -T -c "$Y" >/dev/null
systemctl enable suricata >/dev/null 2>&1 || true
systemctl reset-failed suricata || true
systemctl restart suricata
sleep 3
systemctl is-active suricata
