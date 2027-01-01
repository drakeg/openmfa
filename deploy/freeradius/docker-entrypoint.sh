#!/usr/bin/env bash
# Runs FreeRADIUS and keeps its client list in sync with the OpenMFA admin console.
# FreeRADIUS 3 only reads clients at startup, so a changed list triggers a quick restart
# (after validating the new config; a bad file is never applied).
set -uo pipefail
R=/etc/freeradius/3.0
CLIENTS=$R/openmfa-clients.conf
INTERVAL=${OPENMFA_CLIENT_SYNC_SECONDS:-30}
: "${OPENMFA_API_URL:?set OPENMFA_API_URL}" "${OPENMFA_RADIUS_API_KEY:?set OPENMFA_RADIUS_API_KEY}"
export OPENMFA_LOCAL_RADIUS_SECRET=${OPENMFA_LOCAL_RADIUS_SECRET:-$(head -c 24 /dev/urandom | base64)}
EXTRA=${FREERADIUS_ARGS:-}

fetch() {
  curl -fsS --max-time 10 -H "X-API-Key: $OPENMFA_RADIUS_API_KEY" "$OPENMFA_API_URL/api/radius/clients.conf" -o /tmp/clients.new
}

apply_if_changed() {
  fetch || { echo "[sync] could not reach OpenMFA API"; return 1; }
  cmp -s /tmp/clients.new "$CLIENTS" && return 1
  cp "$CLIENTS" /tmp/clients.bak
  cp /tmp/clients.new "$CLIENTS"
  if ! freeradius -C >/dev/null 2>&1; then
    echo "[sync] new client list failed validation; keeping previous list"
    cp /tmp/clients.bak "$CLIENTS"
    return 1
  fi
  echo "[sync] RADIUS client list changed"
  return 0
}

# Devices FreeRADIUS ignores because no client is registered for them: collected from its log, reported to the admin console
UNKNOWN=/tmp/unknown-clients
# Devices that send a request again while the first one is still being answered: their timeout is too short. One line for each request.
REPEATS=/tmp/repeats
watch_log() { # passes the log on and writes each new address to $UNKNOWN, at most 50 until the next report
  mawk -W interactive -v F="$UNKNOWN" -v R="$REPEATS" '
    /Ignoring duplicate packet from client [A-Za-z0-9_-]+ port .* due to unfinished request/ && match($0, /from client [A-Za-z0-9_-]+ port/) {
      print substr($0, RSTART + 12, RLENGTH - 17) >> R; close(R)
    }
    /Ignoring request to (auth|acct)/ && match($0, /from unknown client [0-9a-fA-F:.]+ port/) {
      ip = substr($0, RSTART + 20, RLENGTH - 25)
      if ((getline line < F) < 0) { n = 0; split("", seen) }
      close(F)
      if (!(ip in seen) && n < 50) { seen[ip] = 1; n++; print ip >> F; close(F) }
    }
    { print; fflush() }'
}
report_unknown() {
  [ -s "$UNKNOWN" ] || return 0
  mv "$UNKNOWN" "$UNKNOWN.send"
  printf '{"addresses":[%s]}' "$(sed 's/.*/"&"/' "$UNKNOWN.send" | paste -sd, -)" |
    curl -fsS --max-time 10 -o /dev/null -H "X-API-Key: $OPENMFA_RADIUS_API_KEY" -H "Content-Type: application/json" \
      --data-binary @- "$OPENMFA_API_URL/api/radius/unknown-clients" || echo "[sync] could not report unknown devices"
}
report_repeats() {
  [ -s "$REPEATS" ] || return 0
  mv "$REPEATS" "$REPEATS.send"
  printf '{"clients":{%s}}' "$(sort "$REPEATS.send" | uniq -c | awk '{printf "%s\"%s\":%d", s, $2, $1; s=","}')" |
    curl -fsS --max-time 10 -o /dev/null -H "X-API-Key: $OPENMFA_RADIUS_API_KEY" -H "Content-Type: application/json" \
      --data-binary @- "$OPENMFA_API_URL/api/radius/repeats" || echo "[sync] could not report repeated requests"
}

# Log to the container's output, so "docker compose logs freeradius" shows refused and unknown clients
start() { freeradius -f -l stdout $EXTRA > >(watch_log) 2>&1 & PID=$!; echo "[radius] started pid $PID"; }

echo "[sync] waiting for OpenMFA API at $OPENMFA_API_URL"
for _ in $(seq 60); do fetch && break; sleep 2; done
apply_if_changed || true
start
trap 'kill $PID 2>/dev/null; exit 0' TERM INT
while true; do
  sleep "$INTERVAL" & wait $!
  if ! kill -0 "$PID" 2>/dev/null; then echo "[radius] exited, restarting"; start; continue; fi
  report_unknown
  report_repeats
  if apply_if_changed; then kill "$PID"; wait "$PID" 2>/dev/null; start; fi
done
