#!/bin/sh
# Loopback only. The SDK test owns and stops the temporary Relay and Node processes.
set -eu
# Relay rejects group-writable directories for its signing files.
umask 077
cd "$(dirname "$0")/.."
export GOWORK=off
artifacts=$(mktemp)
trap 'rm -f "$artifacts"' EXIT
binary() {
  python3 - "$artifacts" "$1" <<'PY'
import json, sys
with open(sys.argv[1]) as f:
    binary, = [a["executable"] for a in map(json.loads, f)
               if a.get("executable") and a["target"]["name"] == sys.argv[2]]
print(binary)
PY
}
(cd ../praxis-relay && cargo +1.99.0 build --locked --bin praxis-relay --message-format=json-render-diagnostics) >"$artifacts"
PRAXIS_RELAY_BIN=$(binary praxis-relay)
(cd ../praxis-node && cargo +1.99.0 test --locked --bin praxis-node --no-run --message-format=json-render-diagnostics) >"$artifacts"
PRAXIS_NODE_TEST=$(binary praxis-node)
export PRAXIS_RELAY_BIN PRAXIS_NODE_TEST
test -x "$PRAXIS_RELAY_BIN" && test -x "$PRAXIS_NODE_TEST" || exit 1
go test -race -count=1 -v -run '^TestMemberRelayWire$' .
