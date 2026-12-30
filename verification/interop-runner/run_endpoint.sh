#!/bin/bash
# The entry point of hatate's endpoint images (HTTP/3 and WebTransport). The
# runner sets ROLE, TESTCASE, REQUESTS, PROTOCOLS (for WebTransport),
# SSLKEYLOGFILE and QLOGDIR; the programs read them and end with exit code 127
# for a test case they do not support.
set -e

child_pid=
terminated_code=0

forward_signal() {
  local code=$1
  terminated_code=$code
  if [ -n "$child_pid" ]; then
    # Non-interactive shells start background (`&`) children with SIGINT
    # ignored, so forward SIGTERM for both TERM and INT.
    kill -TERM "$child_pid" 2>/dev/null || true
  fi
}

# Install signal handlers from the start so SIGTERM/SIGINT are forwarded across
# setup, waiting for the simulator, and running the endpoint binary. Bash stays
# the container's process 1 because the kernel does not deliver unhandled
# signals to process 1 (which would make docker wait out its 10 s grace period
# on every test case).
trap 'forward_signal 143' TERM
trap 'forward_signal 130' INT

# Runs `$@` as a child, forwards TERM/INT to it, and keeps waiting until the
# child actually terminates and is reaped.
run_child() {
  if [ "$terminated_code" -ne 0 ]; then
    return "$terminated_code"
  fi
  "$@" &
  child_pid=$!
  local code=0
  while true; do
    code=0
    wait "$child_pid" || code=$?
    # A signal trap interrupts `wait` before the child finishes exiting; keep
    # waiting while the child (or its unreaped zombie) still exists.
    if kill -0 "$child_pid" 2>/dev/null; then
      continue
    fi
    break
  done
  child_pid=
  return "$code"
}

# The endpoint image's routes through the network simulator.
run_child /setup.sh

# Ensure the qlog directory exists before the endpoint binary tries to write.
mkdir -p /logs/qlog
if [ -n "${QLOGDIR:-}" ]; then
  mkdir -p "$QLOGDIR"
fi

case "${HATATE_PROTOCOL:-}" in
  h3)
    # hatate-interop-{server,client} speak HTTP/3 (ALPN h3) only. In the
    # runner's external `--protocol quic` matrix, every test case other than
    # `http3` uses HTTP/0.9 (`hq-interop`), so exit 127 unless non-H3 test
    # cases are explicitly enabled for hatate-against-hatate self-tests.
    if [ "${HATATE_ALLOW_NON_H3_TESTS:-0}" != "1" ] && [ "${TESTCASE:-}" != "http3" ]; then
      echo "hatate (h3): test case '${TESTCASE:-}' is not supported" >&2
      exit 127
    fi
    server_bin=/hatate-interop-server
    client_bin=/hatate-interop-client
    ;;
  wt)
    server_bin=/hatate-wt-interop-server
    client_bin=/hatate-wt-interop-client
    ;;
  *)
    echo "unknown HATATE_PROTOCOL: ${HATATE_PROTOCOL:-}" >&2
    exit 1
    ;;
esac

case "${ROLE:-}" in
  server)
    run_child "$server_bin"
    exit $?
    ;;
  client)
    # The simulator opens this port once it is ready.
    run_child /wait-for-it.sh sim:57832 -s -t 30
    if [ "$terminated_code" -ne 0 ]; then
      exit "$terminated_code"
    fi
    run_child "$client_bin"
    exit $?
    ;;
  *)
    echo "unknown ROLE: ${ROLE:-}" >&2
    exit 1
    ;;
esac
