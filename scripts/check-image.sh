#!/usr/bin/env bash
# Smoke-test a built image using isolated, disposable storage. Requires curl and Python 3.
set -euo pipefail
umask 077

image=${1:-vlastas-vpn:local}
name="vvpn-smoke-$$"
volume="$name-data"
temporary=$(mktemp -d)
cleanup() {
    result=$?
    if (( result != 0 )); then
        docker logs "$name" >&2 || true
    fi
    docker rm --force "$name" >/dev/null 2>&1 || true
    docker volume rm "$volume" >/dev/null 2>&1 || true
    rm -rf "$temporary"
}
trap cleanup EXIT

test "$(docker image inspect --format '{{.Config.User}}' "$image")" = '10001:10001'
docker volume create "$volume" >/dev/null
docker run --rm --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp \
    --volume "$volume:/data" "$image" bootstrap-admin > "$temporary/invitation.json"
python3 - "$temporary" <<'PY'
import json
import pathlib
import sys

directory = pathlib.Path(sys.argv[1])
account = {"username": "smoke-admin", "password": "temporary image test password"}
(directory / "login.json").write_text(json.dumps(account))
account["token"] = json.loads((directory / "invitation.json").read_text())["token"]
(directory / "redeem.json").write_text(json.dumps(account))
PY

docker run --detach --name "$name" --cap-drop ALL --security-opt no-new-privileges \
    --read-only --tmpfs /tmp --stop-timeout 40 --volume "$volume:/data" \
    --publish 127.0.0.1::8080/tcp --publish 127.0.0.1::51821/udp "$image" >/dev/null
ready() {
    endpoint="http://$(docker port "$name" 8080/tcp)"
    for ((attempt=0; attempt<60; attempt++)); do
        if curl --fail --silent --max-time 2 "$endpoint/login" > "$temporary/login.html"; then
            return
        fi
        sleep 1
    done
    echo 'Container did not serve its login page within 60 seconds' >&2
    return 1
}
ready
grep -q 'Sign in' "$temporary/login.html"
curl --fail --silent --show-error "$endpoint/assets/app.js" > "$temporary/app.js"
test -s "$temporary/app.js"
test "$(curl --silent --output /dev/null --write-out '%{http_code}' "$endpoint/api/v1/server")" = 401
curl --fail --silent --show-error --json "@$temporary/redeem.json" \
    "$endpoint/api/v1/auth/redeem" > "$temporary/account.json"
python3 - "$temporary/account.json" <<'PY'
import json
import sys
assert json.load(open(sys.argv[1]))["role"] == "admin"
PY

docker stop "$name" >/dev/null
test "$(docker inspect --format '{{.State.ExitCode}}' "$name")" = 0
docker start "$name" >/dev/null
ready
curl --fail --silent --show-error --json "@$temporary/login.json" \
    "$endpoint/api/v1/auth/login" > /dev/null
docker stop "$name" >/dev/null
test "$(docker inspect --format '{{.State.ExitCode}}' "$name")" = 0
echo 'Image checks passed: non-root startup, embedded UI, bootstrap, persistent accounts and graceful shutdown.'
