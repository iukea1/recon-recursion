#!/bin/bash
# End-to-end test: scans a throwaway lab twice, with a planted change in between, then closes the finding.
# The lab network is internal, so nothing can leave this machine.
# Usage: tests/lab.sh [directory to keep the results in]
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
image="${RECON_IMAGE:-blacklanternsecurity/bbot:$(cat "$root/.bbot-version")-full}"
net="recon-lab-$$"
work="$(mktemp -d)"
# Extra scan options, e.g. LAB_ARGS=--server
read -r -a lab_args <<<"${LAB_ARGS:-}"
export RECON_DATA="${1:-$work/data}" RECON_DOCKER_ARGS="--network $net"

cleanup() {
    docker rm -f "$net-www" "$net-dev" "$net-staging" "$net-ui" >/dev/null 2>&1 || true
    docker network rm "$net" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT

serve() { # name port host...
    local name="$1" port="$2" aliases=() host
    shift 2
    for host in "$@"; do aliases+=(--network-alias "$host"); done
    docker run -d --name "$net-$name" --network "$net" "${aliases[@]}" -v "$work/$name:/www:ro" -w /www \
        --entrypoint python "$image" -m http.server "$port" >/dev/null
}

expect() { # description, command...
    local what="$1"
    shift
    if "$@" >/dev/null; then echo "ok   $what"; else echo "FAIL $what"; exit 1; fi
}

docker network create --internal "$net" >/dev/null
mkdir -p "$work/www" "$work/dev" "$work/staging/.git"
echo '<title>Lab home</title><h1>Lab home</h1><a href="http://dev.lab.test:8080/">dev</a>' >"$work/www/index.html"
echo '<title>Lab dev Jenkins</title><h1>Development server</h1>' >"$work/dev/index.html"
serve www 80 lab.test www.lab.test
serve dev 8080 dev.lab.test

"$root/bbot.sh" scan lab lab ${lab_args[@]+"${lab_args[@]}"} </dev/null

echo "== planting a forgotten staging server =="
echo '<title>Lab staging</title><h1>Staging, do not index</h1>' >"$work/staging/index.html"
printf '[core]\n\trepositoryformatversion = 0\n' >"$work/staging/.git/config"
serve staging 8081 staging.lab.test vpn.lab.test
# Nothing links to vpn.lab.test, so only a person can know about it.
"$root/bbot.sh" assets lab vpn.lab.test --confirm --tag Berlin </dev/null
echo '<a href="http://staging.lab.test:8081/">staging</a>' >>"$work/www/index.html"

"$root/bbot.sh" scan lab lab ${lab_args[@]+"${lab_args[@]}"} </dev/null
"$root/bbot.sh" diff lab --json </dev/null >"$work/diff.json"
newest="$(find "$RECON_DATA/.bbot/scans" -mindepth 1 -maxdepth 1 -name 'lab.lab.*' | sort | tail -1)"

echo "== checks =="
expect "new host is reported" grep -q '"staging.lab.test"' "$work/diff.json"
expect "new port is reported" grep -q '"staging.lab.test:8081"' "$work/diff.json"
expect "exposed .git folder is reported as a finding" grep -qi 'staging.lab.test:8081/.git' "$work/diff.json"
expect "a confirmed asset is scanned although nothing links to it" grep -q '"vpn.lab.test"' "$work/diff.json"
"$root/bbot.sh" assets lab dev.lab.test --json </dev/null >"$work/dev.json"
expect "an asset that became a seed keeps its history" python3 -c "
import json, sys
about = json.load(open(sys.argv[1]))[0]
sys.exit(not (about['mine']['seed'] and any(s['module'] == 'excavate' for s in about['path'])))" "$work/dev.json"
expect "nothing is reported as gone" python3 -c "
import json, sys
sys.exit(any(k['gone'] for k in json.load(open(sys.argv[1]))['changes'].values()))" "$work/diff.json"
expect "changes.md is written" test -s "$newest/changes.md"
expect "web report is written" test -s "$newest/web_report.html"
expect "screenshots are taken" compgen -G "$newest/gowitness/screenshots/*"
expect "no tools were installed at scan time" sh -c "! grep -q 'Installing module dependencies' '$newest/scan.log'"
expect "results belong to the current user" test -O "$newest/output.json"

echo "== closing the finding =="
"$root/bbot.sh" issues lab --json </dev/null >"$work/issues.json"
issue="$(python3 -c "
import json, sys
print(next(i['id'] for i in json.load(open(sys.argv[1])) if '.git' in i['place'] and i['status'] == 'open'))" "$work/issues.json")"
answer() { # expected result; keeps the output for a failed run
    "$root/bbot.sh" verify lab "$issue" </dev/null >"$work/verify.txt" 2>&1 || true
    grep -q "$1" "$work/verify.txt" || { cat "$work/verify.txt"; return 1; }
}
expect "the open folder is still there" answer "Result: still-there"
docker stop -t 1 "$net-staging" >/dev/null
expect "a stopped server is no proof of a fix" answer "Result: unreachable"
rm -r "$work/staging/.git"
docker start "$net-staging" >/dev/null
expect "the removed folder is proven fixed" answer "Result: gone"
"$root/bbot.sh" issues lab --all --json </dev/null >"$work/issues.json"
expect "the register remembers the fix" python3 -c "
import json, sys
sys.exit(next(i['status'] for i in json.load(open(sys.argv[1])) if i['id'] == sys.argv[2]) != 'fixed')" "$work/issues.json" "$issue"

echo "== an exposure rule =="
issue="$(python3 -c "
import json, sys
print(next(i['id'] for i in json.load(open(sys.argv[1])) if i['module'] == 'rule-admin-tool' and i['status'] == 'open'))" "$work/issues.json")"
expect "the admin tool still breaks the rule" answer "Result: still-there"
echo '<title>Lab dev</title><h1>Development server</h1>' >"$work/dev/index.html"
expect "without it, the rule is proven kept" answer "Result: gone"
"$root/bbot.sh" feed lab --print </dev/null >"$work/feed.jsonl"
expect "the feed tells the whole story" python3 -c "
import json, sys
seen = {r['event'] for r in map(json.loads, open(sys.argv[1])) if r['issue']['id'] == sys.argv[2]}
sys.exit(not {'found', 'fixed'} <= seen)" "$work/feed.jsonl" "$issue"
expect "the report is written" sh -c "cd '$work' && '$root/bbot.sh' report lab </dev/null && grep -q '</html>' lab-report.html"

echo "== the page =="
port=18808
RECON_DOCKER_ARGS="--name $net-ui" RECON_UI_PORT=$port "$root/bbot.sh" ui </dev/null >"$work/ui.txt" 2>&1 &
for _ in $(seq 60); do grep -q "token=" "$work/ui.txt" && break; sleep 0.5; done
status() { curl -s -o /dev/null -w '%{http_code}' --noproxy '*' "$@"; }
link="$(grep -o "http://[^ ]*token=[^ ]*" "$work/ui.txt")"
expect "the link opens it" test "$(status -L -c "$work/jar" -b "$work/jar" "$link")" = 200
expect "it shows the scans" sh -c "curl -s --noproxy '*' -b '$work/jar' http://127.0.0.1:$port/api/state/lab | grep -q staging.lab.test"
mine() { test -z "$(find "$RECON_DATA" -name ".new-*" -prune -o ! -user "$(id -u)" -print)"; }
expect "every file belongs to the current user" mine
expect "nobody else gets in" test "$(status "http://127.0.0.1:$port/api/targets")" = 401
echo "Lab passed."
