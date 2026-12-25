#!/bin/sh
# Installs the Saiph agent on this computer, or updates it. Run as root from
# the unpacked folder: sudo ./install.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
fail() { echo "install: $*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || fail "run this as root, for example with sudo"
[ "$(uname -m)" = x86_64 ] || fail "this package is for x86_64 computers"
[ -d /run/systemd/system ] || fail "this system does not run systemd"

if ! command -v nft >/dev/null; then
	echo "Installing nftables, which directs traffic to the agent..."
	if command -v apt-get >/dev/null; then
		apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nftables >/dev/null
	elif command -v dnf >/dev/null; then dnf install -y -q nftables
	elif command -v pacman >/dev/null; then pacman -S --noconfirm --needed nftables >/dev/null
	elif command -v zypper >/dev/null; then zypper -q install -y nftables
	fi
	command -v nft >/dev/null || fail "nftables is missing; install it and run this again"
fi

id saiph >/dev/null 2>&1 ||
	useradd --system --home-dir /var/lib/saiph --shell /usr/sbin/nologin --comment "Saiph agent" --user-group saiph
install -d -o saiph -g saiph -m 700 /var/lib/saiph
install -d -m 755 /etc/saiph /usr/share/saiph
install -m 755 "$here/saiph-agent" /usr/bin/saiph-agent
install -m 644 "$here/redirect.nft" "$here/release.json" /usr/share/saiph/
install -m 755 "$here/uninstall.sh" /usr/share/saiph/
install -m 644 "$here/saiph-agent.service" "$here/saiph-update.service" "$here/saiph-update.path" /etc/systemd/system/
install -m 644 "$here/ca-environment.sh" /etc/profile.d/saiph-ca.sh
# Kept to go back to, if a later update does not work.
package=/usr/share/saiph/package
if [ "$here" != $package ]; then
	rm -rf $package
	install -d -m 700 $package
	for file in saiph-agent install.sh uninstall.sh saiph-agent.service saiph-update.service \
		saiph-update.path redirect.nft ca-environment.sh release.json; do
		cp "$here/$file" $package/
	done
fi
# An update keeps the settings and identity this device already has.
new=
if [ ! -f /var/lib/saiph/device.json ]; then
	install -m 644 "$here/gateway-ca.pem" "$here/agent.toml" /etc/saiph/
	SAIPH_ENROLL_TOKEN=$(cat "$here/enroll-token") SAIPH_LOG=warn \
		runuser -u saiph -- /usr/bin/saiph-agent enroll >/dev/null ||
		fail "enrollment failed. Can this computer reach $(sed -n 's/^gateway = "\(.*\)"/\1/p' /etc/saiph/agent.toml)? The token may also have expired"
	new=1
fi

# Programs must accept the certificates the agent makes for AI services. These
# two come from the enrollment only: the agent can write where they are kept,
# so a later copy of them could have been tampered with.
root=/etc/saiph/interception-root.pem
key=/usr/share/saiph/release-key
[ -z "$new" ] && [ -f $root ] || install -m 644 /var/lib/saiph/interception-root.pem $root
[ -z "$new" ] && [ -f $key ] || {
	runuser -u saiph -- /usr/bin/saiph-agent release-key >$key.new
	chmod 644 $key.new
	mv $key.new $key
}
if [ -d /usr/local/share/ca-certificates ] && command -v update-ca-certificates >/dev/null; then
	install -m 644 $root /usr/local/share/ca-certificates/saiph.crt
	update-ca-certificates >/dev/null 2>&1
elif [ -d /etc/ca-certificates/trust-source/anchors ]; then
	install -m 644 $root /etc/ca-certificates/trust-source/anchors/saiph.crt
	update-ca-trust
elif [ -d /etc/pki/ca-trust/source/anchors ]; then
	install -m 644 $root /etc/pki/ca-trust/source/anchors/saiph.crt
	update-ca-trust
elif [ -d /etc/pki/trust/anchors ]; then
	install -m 644 $root /etc/pki/trust/anchors/saiph.crt
	update-ca-certificates
else
	echo "install: add $root to this system's trusted certificates by hand" >&2
fi

# On Linux, browsers do not read the system's certificates. Their policies
# also turn off encrypted host names, which the agent could not recognise, and
# add the extension that records sites which refuse an agent in between.
der=$(sed '/-----/d' $root | tr -d '\n')
extension=$(runuser -u saiph -- /usr/bin/saiph-agent extension)
for browser in opt/chrome chromium chromium-browser opt/edge brave; do
	install -d -m 755 "/etc/$browser/policies/managed"
	cat >"/etc/$browser/policies/managed/saiph.json" <<END
{
  "CACertificates": ["$der"],
  "EncryptedClientHelloEnabled": false,
  "ExtensionInstallForcelist": ["$extension"],
  "QuicAllowed": false
}
END
	chmod 644 "/etc/$browser/policies/managed/saiph.json"
done
firefox=/etc/firefox/policies/policies.json
if [ ! -f $firefox ] || grep -q $root $firefox; then
	install -d -m 755 /etc/firefox/policies
	cat >$firefox <<END
{
  "policies": {
    "Certificates": { "Install": ["$root"] },
    "DisableEncryptedClientHello": true
  }
}
END
	chmod 644 $firefox
else
	echo "install: Firefox already has policies here. Add $root under Certificates in $firefox" >&2
fi

systemctl daemon-reload
systemctl enable -q saiph-agent
systemctl enable -q --now saiph-update.path
systemctl restart saiph-agent
echo "Installed. Browsers that are open need a restart."
echo "See what is recorded with: saiph-agent status"
