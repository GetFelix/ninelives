#!/usr/bin/env bash
# Orders certificates from Pebble, Let's Encrypt's test authority, with web/'s
# own client (docs/components/web-gateway.md, "Certificates"). Needs docker.
# Pebble runs on this host's network: it finds the test's names through its own
# hosts file and asks for them on port 5002.
set -euo pipefail
cd "$(dirname "$0")/../web"

image=ghcr.io/letsencrypt/pebble@sha256:0c81f05db371f436c97fb894bd6d2ab8fc9c8e2ce40f8bef8a8e15941bcd75ef
tmp=$(mktemp -d)
id=
trap '[[ -z $id ]] || docker rm --force "$id" >/dev/null; rm -rf "$tmp"' EXIT

# Pebble turns some good nonces away and answers slowly on purpose. Both stay
# on, since the client has to live with them.
id=$(docker run --detach --network host \
  --add-host desk.nl.example:127.0.0.1 --add-host other.nl.example:127.0.0.1 \
  "$image" -config test/config/pebble-config.json -strict)
docker cp "$id:/test/certs/pebble.minica.pem" "$tmp/root.pem"

for _ in $(seq 50); do
  curl --silent --cacert "$tmp/root.pem" https://localhost:14000/dir >/dev/null && break
  sleep 0.2
done

NL_PEBBLE=https://localhost:14000/dir NL_PEBBLE_ROOT="$tmp/root.pem" NL_PEBBLE_REQUIRED=1 \
  cargo test --locked --test pebble -- --nocapture || { docker logs "$id" | tail -60; exit 1; }
