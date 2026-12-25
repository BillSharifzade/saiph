#!/bin/sh
# Removes the Saiph agent and everything install.sh added. Revoke the device
# in the console as well.
set -eu
[ "$(id -u)" = 0 ] || { echo "uninstall: run this as root" >&2; exit 1; }

systemctl disable --now saiph-update.path saiph-agent 2>/dev/null || true
nft delete table inet saiph 2>/dev/null || true
rm -f /etc/systemd/system/saiph-agent.service /etc/systemd/system/saiph-update.service \
	/etc/systemd/system/saiph-update.path /etc/profile.d/saiph-ca.sh /usr/bin/saiph-agent
systemctl daemon-reload

rm -f /usr/local/share/ca-certificates/saiph.crt /etc/ca-certificates/trust-source/anchors/saiph.crt \
	/etc/pki/ca-trust/source/anchors/saiph.crt /etc/pki/trust/anchors/saiph.crt
if command -v update-ca-trust >/dev/null; then
	update-ca-trust
elif command -v update-ca-certificates >/dev/null; then
	update-ca-certificates --fresh >/dev/null 2>&1
fi
rm -f /etc/opt/chrome/policies/managed/saiph.json /etc/chromium/policies/managed/saiph.json \
	/etc/chromium-browser/policies/managed/saiph.json /etc/opt/edge/policies/managed/saiph.json \
	/etc/brave/policies/managed/saiph.json
grep -qs /etc/saiph/interception-root.pem /etc/firefox/policies/policies.json &&
	rm -f /etc/firefox/policies/policies.json

rm -rf /var/lib/saiph /etc/saiph /usr/share/saiph
userdel saiph 2>/dev/null || true
echo "Removed. Browsers that are open need a restart."
