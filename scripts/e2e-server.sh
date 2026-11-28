#!/usr/bin/env bash
# e2e-server.sh — Start/stop the Annex server for E2E testing.
#
# Usage:
#   bash scripts/e2e-server.sh start   # Build client, start server (background)
#   bash scripts/e2e-server.sh stop    # Stop the server
#   bash scripts/e2e-server.sh restart # Stop + start
set -euo pipefail

# BASH_SOURCE, not $0: under `source` $0 is the CALLER's path, so this would
# resolve the repo root relative to whoever sourced it and cd somewhere else
# entirely.
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$REPO_ROOT"

PID_FILE="/tmp/annex-e2e-server.pid"
LOG_FILE="/tmp/annex-e2e-server.log"
DB_DIR_FILE="/tmp/annex-e2e-server.dbdir"
PORT=3000

# The historical pid/dbdir paths remain readable by the browser consumers.
# Only the launch receipt, not either pointer by itself, permits cleanup.
owner_record() {
    python3 "$REPO_ROOT/scripts/e2e-server-owner.py" "$@" \
        --repository "$REPO_ROOT" --pid-file "$PID_FILE" --dbdir-file "$DB_DIR_FILE"
}

# Serialize lifecycle changes with Python's POSIX flock binding, available on
# Linux and macOS without requiring a separate flock executable.
with_server_lock() {
    if ! command -v python3 >/dev/null 2>&1 || ! command -v lsof >/dev/null 2>&1; then
        echo "[e2e] ERROR: python3 and lsof are required for owned E2E server lifecycle"
        return 1
    fi
    owner_record lock --command "$1" --port "$PORT" --log-file "$LOG_FILE"
}

start_server() { with_server_lock start_server_locked; }
stop_server() { with_server_lock stop_server_locked; }
restart_server() { with_server_lock restart_server_locked; }
restart_server_locked() { refuse_during_audit && stop_server_locked && start_server_locked; }

# The pids LISTENING on $PORT — not everything with a socket on it.
#
# `lsof -ti :$PORT` also matches every CLIENT connected to the port: a browser
# context with an open connection to the server is a second pid in that list.
# See scripts/tests/e2e-server-port.test.sh, which fails without the
# restriction.
listener_pids() {
    lsof -ti "tcp:$PORT" -sTCP:LISTEN 2>/dev/null || true
}

# Refuse to take the port out from under a UI audit run.
#
# `scripts/ui-audit.sh` holds an exclusive flock for the length of a run, but
# that lock only ever stopped a second AUDIT. Anything else that reaches this
# script — `e2e-all.sh`, a bare `e2e-server.sh start`, a mistyped argument —
# stopped the audit's server mid-capture, and neither side reports a
# collision: the audit just fails every remaining surface in a few hundred
# milliseconds each.
#
# Proven by doing it, while writing this: `e2e-all.sh bogus` starts a server
# before it validates its argument, and killed a run at surface 52 of 415.
#
# The audit's own call is let through by ANNEX_AUDIT_CHILD, which ui-audit.sh
# exports; everything else is refused while the lock is held.
audit_run_in_progress() {
    [ -n "${ANNEX_AUDIT_CHILD:-}" ] && return 1
    command -v flock >/dev/null 2>&1 || return 1
    local lock="${TMPDIR:-/tmp}/annex-ui-audit.lock"
    [ -e "$lock" ] || return 1
    # Taking the lock in a subshell releases it on exit, so this only ever
    # asks the question.
    if ( flock -n 9 || exit 1 ) 9>>"$lock" 2>/dev/null; then
        return 1
    fi
    return 0
}

refuse_during_audit() {
    if audit_run_in_progress; then
        echo "[e2e] ERROR: a UI audit run holds ${TMPDIR:-/tmp}/annex-ui-audit.lock"
        echo "[e2e] refusing to touch port $PORT — it would kill that run mid-capture."
        echo "[e2e] wait for its owner to finish (record AND verify)."
        echo "[e2e] ANNEX_AUDIT_CHILD is reserved for that audit's own server calls."
        return 1
    fi
    return 0
}

start_server_locked() {
    refuse_during_audit || return 1

    # Every port decision below goes through lsof. Without it listener_pids
    # returns nothing, which reads as "the port is free" — the one answer that
    # is never safe to guess.
    if ! command -v lsof >/dev/null 2>&1; then
        echo "[e2e] ERROR: lsof is required to identify the process holding port $PORT"
        return 1
    fi

    # A port number or legacy PID pointer does not establish process ownership.
    stop_server_locked || return 1

    # And refuse to build for ten minutes if that did not work. Everything
    # below assumes this process ends up owning the port.
    local held
    held=$(listener_pids)
    if [ -n "$held" ]; then
        echo "[e2e] ERROR: port $PORT is still held by PID $(echo $held | tr '\n' ' ') after stop"
        return 1
    fi

    # Prepare ZK artifacts for the client
    echo "[e2e] Preparing ZK artifacts..."
    node scripts/prepare-zk-dev.js 2>&1 | tail -3

    # Build the client (skip tsc, just vite build)
    echo "[e2e] Building frontend..."
    (cd client && npx vite build 2>&1 | tail -3)

    # Build the server binary (release for speed, but debug is fine too)
    echo "[e2e] Building server..."
    cargo build -p annex-server 2>&1 | tail -3

    # Use a fresh DB for each E2E run
    local db_dir
    db_dir=$(mktemp -d /tmp/annex-e2e-XXXXXX)
    db_dir=$(cd "$db_dir" && pwd -P)
    local launch_token directory_identity
    launch_token=$(python3 -c 'import secrets; print(secrets.token_hex(16))')
    directory_identity=$(python3 -c 'import os,sys; s=os.stat(sys.argv[1]); print(f"{s.st_dev}:{s.st_ino}")' "$db_dir")

    echo "[e2e] Starting server (db: $db_dir, log: $LOG_FILE)..."

    # The server PARSES its config-path argument as TOML, so an empty real
    # file is used rather than /dev/null: if anything ever replaces /dev/null
    # with a regular file, passing it here kills the server with a baffling
    # TOML error instead of starting it. Empty means "defaults plus the env
    # overrides below".
    local empty_config="$db_dir/empty-config.toml"
    : > "$empty_config"

    # Rate limits default to 10/10/60 requests per minute, which a browser
    # suite exceeds trivially: the UI audit alone drives ~100 page loads back
    # to back, and every public route keys its bucket by IP, so all of them
    # share one. Left at defaults the suite captures screenshots of
    # "Rate limit exceeded" instead of the UI. Raised here for the harness
    # only — the shipped defaults are unchanged.
    #
    # A public URL is set for a third reason of the same kind. Left unset, the
    # server slug comes from `generate_server_slug()` — random per boot — and
    # it is rendered in the header chip. Masking hides the text but not its
    # width, so the mask box changed size every run and shifted its neighbour's
    # box with it; captures diffed against themselves roughly one run in three.
    # With a URL set the slug is `sha256(url)[..6]`: same value, every time.
    # HTTPS specifically, because that is the shape a real deployment has and
    # it exercises the invite path rather than the "no public URL" branch.
    #
    # WebRTC is configured so the voice stage can capture an actual call. The
    # SFU is in-process (`crates/annex-voice`, webrtc-rs), so the URL is this
    # same server's WebSocket — the credentials only have to be non-empty for
    # `voice_status` to report configured. Left unset, every voice surface can
    # only ever be a pre-call state and the participant grid, media controls
    # and diagnostics are unreachable.
    #
    # Presence pruning is disabled (0) for the same class of reason. It fires
    # on a 60s timer against a 300s inactivity threshold and appends a
    # NODE_PRUNED row to the event log, so whether the audit's event-log
    # screenshots contain that row depends on how far into the run the timer
    # landed — the surface diffed against itself between runs. The audit's
    # identities are idle by construction (their sessions are restored from
    # storage state, not driven), so pruning them tests nothing here.
    ANNEX_CLIENT_DIR=client/dist \
    ANNEX_OPEN_BROWSER=false \
    ANNEX_DB_PATH="$db_dir/annex.db" \
    ANNEX_HOST=127.0.0.1 \
    ANNEX_PORT=$PORT \
    ANNEX_RATE_LIMIT_DEFAULT="${ANNEX_RATE_LIMIT_DEFAULT:-100000}" \
    ANNEX_RATE_LIMIT_REGISTRATION="${ANNEX_RATE_LIMIT_REGISTRATION:-100000}" \
    ANNEX_RATE_LIMIT_VERIFICATION="${ANNEX_RATE_LIMIT_VERIFICATION:-100000}" \
    ANNEX_INACTIVITY_THRESHOLD_SECONDS="${ANNEX_INACTIVITY_THRESHOLD_SECONDS:-0}" \
    ANNEX_PUBLIC_URL="${ANNEX_PUBLIC_URL:-https://annex.audit.test}" \
    ANNEX_WEBRTC_URL="${ANNEX_WEBRTC_URL:-ws://127.0.0.1:$PORT}" \
    ANNEX_WEBRTC_API_KEY="${ANNEX_WEBRTC_API_KEY:-audit}" \
    ANNEX_WEBRTC_API_SECRET="${ANNEX_WEBRTC_API_SECRET:-audit-secret}" \
    ANNEX_E2E_OWNER_TOKEN="$launch_token" \
    ANNEX_E2E_REPOSITORY="$REPO_ROOT" \
    cargo run -p annex-server -- "$empty_config" > "$LOG_FILE" 2>&1 9>&- &

    local pid=$!
    if ! ANNEX_E2E_OWNER_TOKEN="$launch_token" owner_record record --pid "$pid" --database-dir "$db_dir" --directory-identity "$directory_identity"; then
        # The helper checks the launch token/start identity and the directory
        # captured before launch when unwinding any partial metadata writes.
        return 1
    fi

    # Wait for ready — and for the server that is ready to be OURS.
    #
    # `curl /health` on its own cannot tell this server from a leftover on the
    # same port. When the port was already held, the survivor answered "ok" on
    # the first iteration and this printed "Server ready on port 3000 (PID N)"
    # one second after launch, while PID N was on its way to exiting with
    # AddrInUse. The run then drove a database this script never created,
    # which surfaces much later and much less legibly as "founder must be the
    # earliest registrant". `cargo run` execs the binary on Unix, so $pid is
    # the server itself and the listening pid is a direct identity check.
    for i in $(seq 1 90); do
        if ! kill -0 "$pid" 2>/dev/null; then
            echo "[e2e] ERROR: server process $pid exited during startup"
            tail -20 "$LOG_FILE"
            stop_server_locked || true
            return 1
        fi
        if [ "$(listener_pids)" = "$pid" ] &&
           curl -s "http://127.0.0.1:$PORT/health" 2>/dev/null | grep -q '"ok"'; then
            echo "[e2e] Server ready on port $PORT (PID $pid) after ${i}s"
            return 0
        fi
        sleep 1
    done

    echo "[e2e] ERROR: Server failed to start within 90s"
    cat "$LOG_FILE"
    stop_server_locked || true
    return 1
}

stop_server_locked() {
    refuse_during_audit || return 1
    owner_record stop || return 1
    local held
    held=$(listener_pids)
    if [ -n "$held" ]; then
        echo "[e2e] ERROR: port $PORT is still held by unowned PID(s) $held"
        echo "[e2e] preserve that process; resolve the collision with its actual owner before starting this harness."
        return 1
    fi
    return 0
}

# Only dispatch when executed. Sourcing exposes the functions above without
# running anything, which is how scripts/tests/e2e-server-port.test.sh drives
# the port handling against a scratch port.
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    case "${1:-}" in
        start)   start_server ;;
        stop)    stop_server ;;
        restart) restart_server ;;
        *)
            echo "Usage: $0 {start|stop|restart}"
            exit 1
            ;;
    esac
fi
