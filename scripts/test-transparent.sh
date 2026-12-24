#!/usr/bin/env bash
# Runs the real binaries with the shipped firewall rules inside a private
# network namespace. Needs no root and does not touch the host's network.
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)

if [[ ${1:-} != --inside ]]; then
	cargo build --quiet --manifest-path "$repo/Cargo.toml" -p saiph-agent -p saiph-server
	exec unshare --map-root-user --map-auto --mount --net --pid --fork --mount-proc "$0" --inside
fi

work=$(mktemp -d)
chmod 755 "$work"
cd "$work"
# This is PID 1 of the namespace: everything still running ends with it.
trap 'code=$?; [[ $code == 0 ]] || tail -n 20 "$work"/*.log; rm -rf "$work"' EXIT
fail() { echo "FAILED: $*" >&2; exit 1; }
wait_for() { for _ in $(seq 150); do "$@" &>/dev/null && return; sleep 0.1; done; fail "timed out: $*"; }
as() { local uid=$1; shift; setpriv --reuid "$uid" --regid "$uid" --clear-groups "$@"; }

# Existing accounts that differ from one another.
agent=$(id -u bin) user=$(id -u daemon) postgres=$(id -u postgres) bin=$work/bin
install -d "$bin" && cp "$repo"/target/debug/saiph-{agent,server} "$bin" && chmod 755 "$bin"/*

ip link set lo up
ip link add internet type dummy
ip addr add 10.99.0.1/24 dev internet
ip link set internet up
printf '127.0.0.1 localhost\n10.99.0.1 api.anthropic.com other.example\n' >hosts
mount --bind hosts /etc/hosts

# The internet: two sites under one public CA.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=public \
	-keyout public.key -out public.pem 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=site -keyout site.key -out site.csr 2>/dev/null
openssl x509 -req -in site.csr -CA public.pem -CAkey public.key -days 2 -out site.pem \
	-extfile <(echo subjectAltName=DNS:api.anthropic.com,DNS:other.example) 2>/dev/null
cat >site.py <<'PY'
import http.server, json, ssl
class Site(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_POST(self):
        self.rfile.read(int(self.headers["content-length"]))
        body = json.dumps({"model": "m", "content": [{"type": "text", "text": "pong"}]}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *_): pass
server = http.server.ThreadingHTTPServer(("10.99.0.1", 443), Site)
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain("site.pem", "site.key")
server.socket = tls.wrap_socket(server.socket, server_side=True)
server.serve_forever()
PY
python3 -I site.py &>site.log &

install -d -o $postgres pg
as $postgres initdb -U saiph -A trust --no-sync --locale=C -E UTF8 -D pg &>initdb.log
as $postgres postgres -D pg -k "$work/pg" -c listen_addresses= &>postgres.log &
cat >server.toml <<TOML
database_url = "postgres:///postgres?host=$work/pg&user=saiph"
key_dir = "$work/keys"
content_store = "file://$work/content"
gateway_names = ["localhost"]
gateway_listen = "127.0.0.1:8443"
console_listen = "127.0.0.1:8080"
TOML
server=("$bin/saiph-server" --config server.toml)
sql() { psql -h "$work/pg" -U saiph -d postgres -Atc "$1"; }
wait_for sql 'SELECT 1'
"${server[@]}" init >/dev/null
password=$("${server[@]}" create-user admin@corp.example 2>/dev/null | sed -n 's/^Password.*: //p')
"${server[@]}" serve &>server.log &
wait_for curl -fso /dev/null localhost:8080/login

# Everything an administrator does, through the console.
console() { curl -fsS -b "$cookie" -H 'Origin: http://localhost:8080' "http://localhost:8080$1" "${@:2}"; }
cookie=$(curl -fsSi -H 'Origin: http://localhost:8080' localhost:8080/login \
	--data-urlencode email=admin@corp.example --data-urlencode "password=$password" |
	sed -n 's/^set-cookie: \([^;]*\).*/\1/p')
console /policy -d notice_reference=AUP-1 -d notice_url= -d effective_from=2026-01-01 -d dpia_reference=DPIA-1 \
	-d capture_enabled=1 -d parse_at=backend -d when_full=drop_oldest -d raw_days=30 -d event_days=365 \
	-d min_cohort=5 -d 'note=Go live'
token=$(console /devices/tokens -d label=test -d uses=1 -d days=1 | command grep -o 'saiph-[0-9a-f]\{32\}' | sed -n 1p)

install -d -o $agent -m 700 state
install -d -o $agent run
cp keys/gateway-ca.pem . && chmod 644 gateway-ca.pem public.pem
cat >agent.toml <<TOML
gateway = "https://localhost:8443"
gateway_ca = "$work/gateway-ca.pem"
state_dir = "$work/state"
status_file = "$work/run/status.json"
transparent_listen = "127.0.0.1:8878"
TOML
export SSL_CERT_FILE=$work/public.pem
SAIPH_ENROLL_TOKEN=$token as $agent "$bin/saiph-agent" --config agent.toml enroll >/dev/null
as $agent "$bin/saiph-agent" --config agent.toml run &>agent.log &
agent_pid=$!
wait_for curl -fso /dev/null localhost:8877/healthz
wait_for command grep -q 'policy applied' agent.log
sed "s/\"saiph\"/$agent/" "$repo/packaging/linux/redirect.nft" | nft -f -

cp state/interception-root.pem root.pem && chmod 644 root.pem
ask() { as $user curl -sS --max-time 10 --cacert "$1" "https://$2/v1/messages" -H 'content-type: application/json' \
	-d '{"model":"m","messages":[{"role":"user","content":"ping from the command line"}]}'; }

# The program under test knows nothing about a proxy.
[[ $(ask root.pem api.anthropic.com) == *pong* ]] || fail "intercepted request"
[[ $(ask public.pem other.example) == *pong* ]] || fail "another site must keep its own certificate"
ask root.pem other.example &>/dev/null && fail "another site was intercepted"
for _ in $(seq 100); do [[ $(sql 'SELECT count(*) FROM interactions') == 1 ]] && break; sleep 0.1; done
[[ $(sql 'SELECT service, channel, app, prompt_chars, response_chars FROM interactions') == 'claude|cli|curl|26|4' ]] ||
	fail "recorded: $(sql 'SELECT * FROM interactions')"
expected=$(getent passwd $user | cut -d: -f1)
[[ $(sql 'SELECT os_user FROM accounts') == "${expected:-uid:$user}" ]] || fail "attributed to: $(sql 'SELECT os_user FROM accounts')"
as $user "$bin/saiph-agent" status --file "$work/run/status.json" | command grep -q 'Policy *AUP-1' || fail "status for ordinary users"
as $user cat state/device.json &>/dev/null && fail "ordinary users can read the agent's state"

# What the service unit does when the agent dies.
kill -9 $agent_pid
nft delete table inet saiph
[[ $(ask public.pem api.anthropic.com) == *pong* ]] || fail "no direct connection after the agent stopped"
"${server[@]}" verify-audit 2>/dev/null
echo "Transparent mode works."
