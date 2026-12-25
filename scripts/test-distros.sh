#!/usr/bin/env bash
# Runs test-linux.sh on several distributions, in containers with systemd, with
# the programs in the image "saiph" that up.sh builds.
set -euo pipefail
cd "$(dirname "$0")/.."
name=saiph-test-distro
programs=$(mktemp -d)
trap 'docker rm -f $name &>/dev/null || true; rm -rf "$programs"' EXIT
docker create --name $name saiph >/dev/null
docker cp $name:/usr/bin/saiph-server "$programs/"
docker cp $name:/usr/share/saiph/agents/linux-x86_64/saiph-agent "$programs/"
docker rm $name >/dev/null

on() {
	echo "== $1"
	docker build -q -t $name - <<DOCKERFILE
FROM $1
RUN $2
CMD ["/sbin/init"]
DOCKERFILE
	docker run -d --name $name --privileged --cgroupns private --tmpfs /run --tmpfs /tmp \
		-v "$PWD/scripts:/repo/scripts:ro" -v "$programs:/programs:ro" $name >/dev/null
	docker exec $name timeout 60 systemctl is-system-running --wait || true
	docker exec -e PROGRAMS=/programs $name bash -c \
		'PATH=$PATH:$(ls -d /usr/lib/postgresql/*/bin 2>/dev/null | tail -n 1) /repo/scripts/test-linux.sh'
	docker rm -f $name >/dev/null
}
on debian:12 'apt-get update && apt-get install -y --no-install-recommends systemd-sysv postgresql curl ca-certificates nftables procps'
on fedora:43 'dnf install -y systemd postgresql-server curl nftables procps-ng diffutils'
on archlinux 'pacman -Syu --noconfirm postgresql nftables procps-ng'
echo 'All distributions work.'
