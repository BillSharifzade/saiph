#!/bin/sh
# Builds and starts the backend in Docker, or updates it.
#
#   scripts/up.sh                      try it on this computer
#   scripts/up.sh saiph.example.com    for a company: the name people and
#                                      devices reach this server by
set -eu
cd "$(dirname "$0")/.."

if [ ! -f .env ]; then
	host=${1:-localhost}
	umask 077
	{
		echo "SAIPH_HOST=$host"
		if [ "$host" = localhost ]; then
			echo "SAIPH_URL=http://localhost:8080"
		else
			echo "SAIPH_URL=https://$host"
			echo "COMPOSE_PROFILES=https"
		fi
		echo "POSTGRES_PASSWORD=$(od -An -tx1 -N24 /dev/urandom | tr -d ' \n')"
	} >.env
	echo "Wrote .env for $host."
elif [ $# -gt 0 ] && ! grep -qx "SAIPH_HOST=$1" .env; then
	echo "This installation uses another name; change it in .env." >&2
	exit 1
fi

# Leaves the computer usable, and does not run it out of memory.
memory=$(awk '/^MemAvailable/ { print int($2 / 2 / 1024 / 1024) }' /proc/meminfo 2>/dev/null || echo 2)
jobs=$(($(getconf _NPROCESSORS_ONLN) / 2))
[ "${memory:-2}" -ge "$jobs" ] || jobs=${memory:-2}
[ "$jobs" -ge 1 ] || jobs=1
echo "Building, $jobs files at a time. The first time takes a while."
docker build --build-arg JOBS="$jobs" -t saiph .
docker compose up -d --wait
url=$(sed -n 's/^SAIPH_URL=//p' .env)
echo
if [ "$(docker compose exec -T db psql -U saiph -tAc 'SELECT count(*) FROM users')" = 0 ]; then
	# The last one, because every start of the server makes a new code.
	link=$(docker compose logs --no-color --no-log-prefix server | grep -o 'http[^ ]*/setup?code=[0-9a-f]*' | tail -n 1)
	echo "Create the administrator: $link"
	echo "Then back up the keys; without them stored text cannot be read:"
	echo "  docker compose cp server:/var/lib/saiph-server/keys ./saiph-keys"
else
	echo "Running at $url"
fi
