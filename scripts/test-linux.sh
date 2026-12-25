#!/usr/bin/env bash
# Installs the agent the way the console tells an administrator to, uses an AI
# service through it, updates it, lets an update fail, and removes it. It
# changes the computer it runs on, so use a throwaway one. Run as root, with
# PostgreSQL on the PATH and the two programs built.
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
programs=${PROGRAMS:-$repo/target/debug}
work=/var/tmp/saiph-test
[[ $(id -u) == 0 && -d /run/systemd/system ]] || { echo "run this as root, on a system with systemd" >&2; exit 1; }
rm -rf $work && mkdir -p $work/agents/linux-x86_64 && chmod 755 $work && cd $work
agent=$work/agents/linux-x86_64/saiph-agent
cp "$programs/saiph-server" . && cp "$programs/saiph-agent" "$agent"

finish() {
	code=$?
	if [[ $code != 0 ]]; then
		tail -n 20 server.log || true
		journalctl --no-pager -n 60 -u saiph-agent -u saiph-update -u saiph-update.path || true
	fi
	kill "${server:-}" 2>/dev/null || true
	runuser -u postgres -- "$(command -v pg_ctl)" -D $work/pg -m immediate stop >/dev/null || true
}
trap finish EXIT
check() { local what=$1; shift; if "$@"; then echo "ok: $what"; else echo "FAILED: $what" >&2; exit 1; fi; }
wait_for() {
	local what=$1; shift
	for _ in $(seq 360); do "$@" &>/dev/null && { echo "ok: $what"; return; }; sleep 0.5; done
	echo "FAILED: $what" >&2; exit 1
}
sql() { psql -h $work/pg -U saiph -d postgres -Atc "$1"; }
is() { [[ $(sql "$1") == "$2" ]]; }

install -d -o postgres pg
runuser -u postgres -- "$(command -v initdb)" -U saiph -A trust --no-sync --locale=C -E UTF8 -D $work/pg >/dev/null
runuser -u postgres -- "$(command -v pg_ctl)" -D $work/pg -o "-k $work/pg -c listen_addresses=" -l $work/pg/log -w start >/dev/null
cat >server.toml <<TOML
database_url = "postgres:///postgres?host=$work/pg&user=saiph"
key_dir = "$work/keys"
content_store = "file://$work/content"
create_keys = true
gateway_names = ["localhost"]
gateway_listen = "127.0.0.1:8443"
console_listen = "127.0.0.1:8080"
agent_dir = "$work/agents"
TOML
mkdir content
start_server() {
	if [[ -n ${server:-} ]]; then kill "$server"; wait "$server" || true; fi
	./saiph-server --config server.toml serve &>>server.log &
	server=$!
	wait_for 'the backend answers' curl -fso /dev/null localhost:8080/healthz
}
start_server
password=$(./saiph-server --config server.toml create-user admin@corp.example 2>/dev/null | sed -n 's/^Password.*: //p')
cookie=$(curl -fsSi -H 'Origin: http://localhost:8080' localhost:8080/login \
	--data-urlencode email=admin@corp.example --data-urlencode "password=$password" | sed -n 's/^set-cookie: \([^;]*\).*/\1/p')
console() { curl -fsS -b "$cookie" -H 'Origin: http://localhost:8080' "http://localhost:8080$1" "${@:2}"; }
console /policy -d notice_reference=AUP-1 -d notice_url= -d effective_from=2026-01-01 -d dpia_reference=DPIA-1 \
	-d capture_enabled=1 -d parse_at=backend -d when_full=drop_oldest -d raw_days=30 -d event_days=365 \
	-d min_cohort=5 -d 'note=Go live'

# Exactly the command that the console shows.
page=$(console /devices -d label=test -d uses=1 -d days=1 | sed 's/&quot;/"/g; s/&amp;/\&/g')
command=$(sed -n 's|.*<pre>\(curl -[^<]*install\.sh\)</pre>.*|\1|p' <<<"$page" | sed -n 1p)
check 'the console shows an install command' [ -n "$command" ]
echo "$command"
command -v sudo >/dev/null || { sudo() { "$@"; }; export -f sudo; }
bash -c "$command"

reports() { saiph-agent status | grep -q 'Policy *AUP-1'; }
running() { systemctl is-active -q saiph-agent && curl -fso /dev/null localhost:8877/healthz; }
wait_for 'the agent runs' running
wait_for 'the policy arrived' reports
check 'under its own account' [ "$(ps -o user= -C saiph-agent)" = saiph ]
check 'which cannot replace what updates are checked with' [ "$(stat -c %U:%a /usr/share/saiph/release-key)" = root:644 ]
wait_for 'the redirect is in place' nft list table inet saiph

# A program that knows nothing about the agent. Without a key the service
# answers 401. Asking it is what counts here.
ask() {
	curl -sSo /dev/null --max-time 20 -w '%{http_code}' https://api.anthropic.com/v1/messages -H 'content-type: application/json' \
		-d "{\"model\":\"claude-haiku-5-5\",\"max_tokens\":5,\"messages\":[{\"role\":\"user\",\"content\":\"installation test $1\"}]}"
}
check 'the service answers through the agent' [ "$(ask 1)" = 401 ]
wait_for 'it was recorded' is 'SELECT count(*) FROM interactions' 1
check 'and attributed' is 'SELECT os_user FROM accounts' root

installed() { sed -n 's/.*"id":"\([^"]*\)".*/\1/p' /usr/share/saiph/release.json; }
one=$(installed)
identity=$(sha256sum /var/lib/saiph/device.json)

# A new release: programs do not mind something at their end.
printf 'new' >>"$agent"
start_server
systemctl restart saiph-agent
wait_for 'the agent is back' running
sleep 3
check 'nothing is installed before it is let through' [ "$(installed)" = "$one" ]
console /devices/rollout -d to=everyone
systemctl restart saiph-agent
changed() { [[ $(installed) != "$one" ]]; }
wait_for 'the update was installed' changed
settled() { ! systemctl is-active -q saiph-update.service && [[ $(systemctl show -P SubState saiph-update.service) == dead ]] && running; }
wait_for 'the updater is done' settled
check 'it did not go back' [ ! -e /usr/share/saiph/failed-update.json ]
check 'the program is the new one' cmp -s "$agent" /usr/bin/saiph-agent
check 'the device kept its identity' [ "$(sha256sum /var/lib/saiph/device.json)" = "$identity" ]
check 'it records as before' [ "$(ask 2)" = 401 ]
wait_for 'it was recorded' is 'SELECT count(*) FROM interactions' 2
two=$(installed)

# A release that cannot work.
cp "$agent" good
printf '#!/bin/sh\nexit 3\n' >"$agent"
start_server
console /devices/rollout -d to=everyone
systemctl restart saiph-agent
wait_for 'the broken update was tried' test -e /usr/share/saiph/failed-update.json
wait_for 'the updater is done' settled
check 'the version before is back' cmp -s good /usr/bin/saiph-agent
check 'and known as such' [ "$(installed)" = "$two" ]
check 'it records as before' [ "$(ask 3)" = 401 ]
wait_for 'it was recorded' is 'SELECT count(*) FROM interactions' 3
failure_shown() { console /devices | grep -q 'Update failed'; }
systemctl restart saiph-agent
wait_for 'the console says that it failed' failure_shown

# The agent's folder is not trusted, whatever is in it.
sed 's/"version":"[^"]*"/"version":"99.0.0"/' /var/lib/saiph/update/release.json >forged.json
runuser -u saiph -- sh -c 'cat >/var/lib/saiph/update/release.json' <forged.json
refused() { [[ $(systemctl show -P Result saiph-update.service) == exit-code ]]; }
wait_for 'a forged update is refused' refused
check 'and changes nothing' cmp -s good /usr/bin/saiph-agent

/usr/share/saiph/uninstall.sh
check 'the service is gone' [ ! -e /etc/systemd/system/saiph-agent.service ]
check 'the updater is gone' [ ! -e /etc/systemd/system/saiph-update.path ]
check 'the files are gone' [ ! -e /usr/share/saiph -a ! -e /var/lib/saiph -a ! -e /etc/saiph ]
nft list table inet saiph &>/dev/null && { echo 'FAILED: the redirect is still there' >&2; exit 1; }
check 'the service can be reached directly' [ "$(ask 4)" = 401 ]
echo 'Linux works.'
