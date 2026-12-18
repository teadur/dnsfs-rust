#!/usr/bin/env bash
# Manage the BIND test server (zone fs.test. on 127.0.0.1:5353, TSIG key dnsfs-test).
set -euo pipefail

NAME=dnsfs-test-bind
IMAGE=internetsystemsconsortium/bind9:9.20
FIXTURE="$(cd "$(dirname "$0")/.." && pwd)/tests/bind"

up() {
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    # The zone dir is a tmpfs: BIND writes a journal next to the zone file.
    docker run -d --name "$NAME" --network host \
        -v "$FIXTURE:/fixture:ro" \
        --tmpfs /zones:mode=0755 \
        --entrypoint sh "$IMAGE" -c '
            cp /fixture/fs.test.zone /zones/fs.test.zone &&
            chown -R bind:bind /zones &&
            exec named -g -u bind -c /fixture/named.conf' >/dev/null
    for _ in $(seq 1 50); do
        if dig +time=1 +tries=1 +short -p 5353 @127.0.0.1 SOA fs.test 2>/dev/null | grep -q .; then
            echo "$NAME is up"
            return 0
        fi
        sleep 0.2
    done
    echo "BIND did not answer in time" >&2
    docker logs "$NAME" >&2 || true
    return 1
}

case "${1:-}" in
    up) up ;;
    down) docker rm -f "$NAME" >/dev/null 2>&1 || true ;;
    pause) docker pause "$NAME" >/dev/null ;;
    unpause) docker unpause "$NAME" >/dev/null ;;
    *) echo "usage: $0 up|down|pause|unpause" >&2; exit 2 ;;
esac
