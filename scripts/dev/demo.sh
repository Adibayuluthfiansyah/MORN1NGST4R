#!/usr/bin/env bash
# Local demo launcher: PostgreSQL 18, the Go API and the Next.js production
# build on loopback, in one foreground command. See README "Install and start".
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CORE="$ROOT/services/core"
WEB="$ROOT/apps/web"
PGCLUSTER="$ROOT/scripts/db/pg-cluster.sh"

API_PORT=8080
WEB_PORT=3000
API_URL="http://127.0.0.1:${API_PORT}"

# Prepared offline inventory snapshots, one <programId>.txt per program. The API
# only reads this directory; it never writes there and never contacts a target.
INVENTORY_DIR="${MORNINGSTAR_INVENTORY_SOURCE_DIR:-$ROOT/.local/demo-inventory}"
mkdir -p "$INVENTORY_DIR"

log() { printf 'demo: %s\n' "$*" >&2; }
die() { printf 'demo: %s\n' "$*" >&2; exit 1; }

# --- prerequisites -----------------------------------------------------------
for tool in go node npm; do
  command -v "$tool" >/dev/null 2>&1 || die "$tool is not on PATH (see README requirements)"
done
[ -x "$PGCLUSTER" ] || die "missing $PGCLUSTER"

# The bootstrap secret needs a memory-backed runtime directory. A normal login
# session already exports XDG_RUNTIME_DIR; derive it only when it is unset.
if [ -z "${XDG_RUNTIME_DIR:-}" ] && [ -d "/run/user/$(id -u)" ]; then
  export XDG_RUNTIME_DIR="/run/user/$(id -u)"
fi

# --- one listener per port; never stop a process this script did not start ---
port_in_use() {
  (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null
}
if port_in_use "$API_PORT"; then
  die "127.0.0.1:$API_PORT is already in use; stop that process and retry"
fi
if port_in_use "$WEB_PORT"; then
  die "127.0.0.1:$WEB_PORT is already in use; stop that process and retry"
fi

# --- process supervision -----------------------------------------------------
STARTED_PG=0
API_PID=""
WEB_PID=""

stop_group() {
  local pid="$1" i
  [ -n "$pid" ] || return 0
  kill -TERM -- "-$pid" 2>/dev/null || true
  for ((i = 0; i < 50; i++)); do
    kill -0 -- "-$pid" 2>/dev/null || return 0
    sleep 0.1
  done
  kill -KILL -- "-$pid" 2>/dev/null || true
}

cleanup() {
  local status=$?
  trap - EXIT INT TERM
  stop_group "$WEB_PID"
  stop_group "$API_PID"
  wait 2>/dev/null || true
  # PostgreSQL is stopped only when this launcher started it.
  if [ "$STARTED_PG" = 1 ]; then
    "$PGCLUSTER" stop
  fi
  exit "$status"
}
trap cleanup EXIT INT TERM

# --- PostgreSQL --------------------------------------------------------------
DATA_DIR="$("$PGCLUSTER" paths | sed -n 's/^data=//p')"
SOCKET_DIR="$("$PGCLUSTER" paths | sed -n 's/^socket=//p')"
[ -n "$DATA_DIR" ] || die "could not read the PostgreSQL data directory"
[ -n "$SOCKET_DIR" ] || die "could not read the PostgreSQL socket directory"

if [ -d "$DATA_DIR" ]; then
  # Reuse the existing cluster and its data; start it only when it is stopped.
  if ! "$PGCLUSTER" status >/dev/null 2>&1; then
    "$PGCLUSTER" start
    STARTED_PG=1
  fi
else
  "$PGCLUSTER" init
  "$PGCLUSTER" start
  STARTED_PG=1
  "$PGCLUSTER" bootstrap
fi

# --- build -------------------------------------------------------------------
log "applying migrations"
( cd "$ROOT" && make --no-print-directory db-migrate )

log "building the Go API"
( cd "$ROOT" && make --no-print-directory build-go )

log "building the production web app"
( cd "$ROOT" && MORNINGSTAR_API_ORIGIN="$API_URL" make --no-print-directory build-web )

# --- readiness ---------------------------------------------------------------
http_ok() {
  local port="$1" path="$2" fd line
  exec {fd}<>"/dev/tcp/127.0.0.1/$port" 2>/dev/null || return 1
  printf 'GET %s HTTP/1.0\r\nHost: 127.0.0.1:%s\r\nConnection: close\r\n\r\n' \
    "$path" "$port" >&"$fd"
  IFS= read -r -t 2 line <&"$fd" || true
  exec {fd}<&-
  exec {fd}>&-
  [[ "$line" == *" 200 "* ]]
}

wait_ready() {
  local pid="$1" port="$2" path="$3" label="$4" i status
  for ((i = 0; i < 600; i++)); do
    if ! kill -0 "$pid" 2>/dev/null; then
      set +e
      wait "$pid"
      status=$?
      set -e
      log "$label exited during startup (status $status)"
      exit "$status"
    fi
    if http_ok "$port" "$path" 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  log "$label did not answer on 127.0.0.1:$port"
  exit 1
}

# --- API ---------------------------------------------------------------------
log "starting the Go API on 127.0.0.1:$API_PORT"
( cd "$CORE" && exec setsid env \
    MORNINGSTAR_DB_SOCKET_DIR="$SOCKET_DIR" \
    MORNINGSTAR_INVENTORY_SOURCE_DIR="$INVENTORY_DIR" \
    ./bin/server ) &
API_PID=$!
wait_ready "$API_PID" "$API_PORT" "/api/v1/health/ready" "Go API"

# --- web ---------------------------------------------------------------------
log "starting the web app on 127.0.0.1:$WEB_PORT"
( cd "$WEB" && exec setsid env \
    MORNINGSTAR_API_ORIGIN="$API_URL" \
    ./node_modules/.bin/next start -H 127.0.0.1 -p "$WEB_PORT" ) &
WEB_PID=$!
wait_ready "$WEB_PID" "$WEB_PORT" "/workflow" "web app"

printf '\n'
printf 'demo: ready\n'
printf 'demo:   workflow  http://127.0.0.1:%s/workflow\n' "$WEB_PORT"
printf 'demo:   api       %s/api/v1/health/ready\n' "$API_URL"
if [ -n "${XDG_RUNTIME_DIR:-}" ] && [ -f "$XDG_RUNTIME_DIR/morningstar/bootstrap-secret" ]; then
  printf 'demo:   first-run secret  %s/morningstar/bootstrap-secret\n' "$XDG_RUNTIME_DIR"
  printf 'demo:   read it with      cat "%s/morningstar/bootstrap-secret"\n' "$XDG_RUNTIME_DIR"
fi
printf 'demo: press Ctrl+C to stop\n'
printf '\n'

# --- supervise ---------------------------------------------------------------
# Return the exit status of the first server that stops, and let the trap stop
# the other one and the database when this launcher started it.
set +e
wait -n "$API_PID" "$WEB_PID"
STATUS=$?
set -e
log "a server stopped (status $STATUS); shutting down"
exit "$STATUS"