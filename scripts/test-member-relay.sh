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
if [ -n "${PRAXIS_DECK_WIRE_TEST:-}" ]; then
  : "${PRAXIS_TEST_CODEX_CONTAINER:?set the local Praxis runtime container name}"
  test -f "$PRAXIS_DECK_WIRE_TEST"
  dir=$(mktemp -d)
  trap 'rm -f "$artifacts" "$dir/sdk.test" "$dir/control.test" "$dir/result"; rmdir "$dir"' EXIT
  export PRAXIS_SDK_TEST="$dir/sdk.test"
  go test -c -o "$PRAXIS_SDK_TEST" .
  export PRAXIS_DECK_CONTROL_TEST="$dir/control.test"
  (cd ../praxis-control/backend && go test -c -o "$PRAXIS_DECK_CONTROL_TEST" ./internal/composition/relayconnections)
  cd ../praxis-code
  if ! GOOSE_DISABLE_KEYRING=1 CARGO_PROFILE_TEST_DEBUG=0 cargo +1.99.0 test --locked -p goose --no-default-features --features rustls-tls,acp-http,otel --lib -j4 -- --ignored --exact acp::transport::deck_wire::deck_member_wire --nocapture >"$dir/result" 2>&1; then
    cat "$dir/result"
    exit 1
  fi
  cat "$dir/result"
  grep -q 'test acp::transport::deck_wire::deck_member_wire ... ok' "$dir/result"
  grep -q 'Verdent browser -> Relay -> Node verified' "$dir/result"
  exit 0
fi
go test -race -count=1 -v -run '^TestMemberRelayWire$' .
