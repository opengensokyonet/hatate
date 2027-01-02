#!/usr/bin/env bash
# Runs the HTTP/3 server against the client, and against curl, and the
# WebTransport server against the client, on the loopback interface, and prints
# a line for each check. Goes on after a failure, and exits with 1 at the end if
# there was one.
#
# Usage: self-test.sh PROGRAMS [DIRECTORY]
#   PROGRAMS   the directory of hatate-interop-server, hatate-interop-client,
#              hatate-wt-interop-server and hatate-wt-interop-client
#   DIRECTORY  where the files, the logs and the qlogs go, a new temporary
#              directory if it is left out. The directories www, client-www,
#              certs, out and logs in it are removed first, whoever made them.
#
# Needs openssl, and a curl with HTTP/3 (CURL, /usr/bin/curl by default).
set -u
umask 077

[ $# -ge 1 ] || { sed -n '2,15s/^# \{0,1\}//p' "$0" >&2; exit 2; }
programs=$(cd "$1" && pwd) || exit 2
curl=${CURL:-/usr/bin/curl}
work=${2:-$(mktemp -d)}
mkdir -p "$work" && work=$(cd "$work" && pwd) || exit 2
www=$work/www certs=$work/certs out=$work/out logs=$work/logs
client_www=$work/client-www
rm -rf "$www" "$certs" "$out" "$logs" "$client_www"
mkdir -p "$www" "$certs" "$out" "$logs"
echo "files and logs: $work"

server_pid=
stop() {
  # one that is stopped ends once it goes on
  [ -z "$server_pid" ] ||
    { kill "$server_pid"; kill -CONT "$server_pid"; wait "$server_pid"; } 2>/dev/null
  server_pid=
}
trap stop EXIT

head -c 1024 /dev/urandom >"$www/1K"
head -c 1048576 /dev/urandom >"$www/1M"
head -c 10485760 /dev/urandom >"$www/10M"
split --number=100 --numeric-suffixes --suffix-length=3 "$www/1M" "$www/part"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
  -subj /CN=localhost -addext subjectAltName=DNS:localhost \
  -keyout "$certs/priv.key" -out "$certs/cert.pem" 2>"$logs/openssl" ||
  { cat "$logs/openssl"; exit 1; }

failed=0
# check NAME COMMAND...: the check passes if the command does
check() {
  local name=$1
  shift
  if "$@"; then
    echo "ok      $name"
  else
    echo "FAILED  $name"
    failed=$((failed + 1))
  fi
}
equal() { [ "$1" = "$2" ] || { echo "        got '$1', not '$2'"; false; }; }

# serve TESTCASE [NAME [PROGRAM [VARIABLE=VALUE...]]]: starts a server on a port
# of the system's choice
serve() {
  local case=$1 name=${2:-$1} program=${3:-hatate-interop-server}
  shift $(($# < 3 ? $# : 3))
  stop
  log=$logs/server-$name
  mkdir -p "$logs/qlog-$name"
  env TESTCASE="$case" HATATE_INTEROP_WWW="$www" HATATE_INTEROP_CERTS="$certs" \
    HATATE_INTEROP_ADDRESS=::1 HATATE_INTEROP_PORT=0 QLOGDIR="$logs/qlog-$name" \
    SSLKEYLOGFILE="$logs/keys-$name" "$@" \
    "$programs/$program" 2>"$log" &
  server_pid=$!
  local line
  for _ in $(seq 100); do
    line=$(grep -m 1 'listening on' "$log") && break
    kill -0 "$server_pid" 2>/dev/null || break
    sleep 0.1
  done
  [ -n "$line" ] || { echo "the server does not start:"; cat "$log"; exit 1; }
  origin=https://localhost:${line##*:}
}

# fetch NAME TESTCASE PATHS [VARIABLE=VALUE...]: runs the client
fetch() {
  local name=$1 case=$2 path urls=
  for path in $3; do urls+="$origin/$path "; done
  shift 3
  mkdir -p "$logs/qlog-$name"
  env TESTCASE="$case" REQUESTS="$urls" HATATE_INTEROP_DOWNLOADS="$out/$name" \
    QLOGDIR="$logs/qlog-$name" SSLKEYLOGFILE="$logs/keys-$name" "$@" "$programs/hatate-interop-client" 2>"$logs/$name"
}
fetched() {
  local name=$1 file
  shift
  for file in "$@"; do cmp "$www/$file" "$out/$name/$file" || return; done
}
# transfer TESTCASE: three files, by a server and a client of the test case
transfer() { fetch "client-$1" "$1" "1K 1M 10M" && fetched "client-$1" 1K 1M 10M; }
status_of() { "$@"; equal $? "$expected"; }

echo "== the client"
expected=127
check "the server refuses an unknown test case" \
  status_of env TESTCASE=x7Kq2 "$programs/hatate-interop-server" 2>"$logs/server-unknown"
check "the client refuses an unknown test case" \
  status_of env TESTCASE=x7Kq2 "$programs/hatate-interop-client" 2>"$logs/client-unknown"
expected=1
check "server fails without a certificate" status_of env TESTCASE=http3 \
  HATATE_INTEROP_CERTS="$certs/absent" "$programs/hatate-interop-server" 2>"$logs/no-cert"
check "missing certificate is a TLS failure" \
  grep -q '^server: layer=tls cannot load the certificate:' "$logs/no-cert"
for case in chacha20 retry resumption zerortt; do
  serve "$case"
  check "$case: 1 KiB, 1 MiB and 10 MiB" transfer "$case"
done
check "retry: the server sent a Retry" \
  grep -q '"retry_source_connection_id"' -r "$logs/qlog-client-retry"
check "resumption: the second connection alone resumes a session" \
  equal "$(grep 'resumes a session' "$logs/client-resumption")" \
  "client: connection 2 is established, and resumes a session"
check "zerortt: the requests go in 0-RTT" grep -q 'sends 0-RTT' "$logs/client-zerortt"
check "zerortt: the 0-RTT is not rejected" \
  equal "$(grep -c 'was rejected' "$logs/client-zerortt")" 0
serve http3
check "http3: 1 KiB, 1 MiB and 10 MiB" transfer http3
for side in client server; do
  check "http3: $side reports the plain HTTP/3 profile" \
    grep -Fxq "$side: quic=v1 alpn=h3 wt=off" "$logs/$side-http3"
done
check "http3: no Retry, which the check of retry would see" \
  equal "$(grep -c '"retry_source_connection_id"' "$logs"/qlog-client-http3/*)" 0
check "http3: the client tells why the connection ended" \
  grep -q '^client: connection 1 ended: layer=h3 closed locally: ' "$logs/client-http3"
check "http3: both sides log the same keys" \
  cmp <(sort "$logs/keys-http3") <(sort "$logs/keys-client-http3")
check "http3: the keys of the 1-RTT packets are logged" \
  equal "$(grep -c '_TRAFFIC_SECRET_0 ' "$logs/keys-client-http3")" 2
expected=1
check "a file that is not there: exit code" status_of fetch client-missing http3 "1K none"
check "a file that is not there: the status is told" \
  grep -qx 'client: layer=app /none failed: the answer has the status 404' "$logs/client-missing"
check "a file that is not there: the other one is fetched" fetched client-missing 1K
check "a file that is not there: nothing is saved for it" [ ! -e "$out/client-missing/none" ]
check "HEAD" fetch client-head http3 "1K 10M" HATATE_INTEROP_METHOD=HEAD
check "POST /echo without content" fetch client-empty http3 echo HATATE_INTEROP_METHOD=POST
check "POST /echo of 1 MiB" fetch client-echo http3 echo \
  HATATE_INTEROP_METHOD=POST HATATE_INTEROP_BODY_BYTES=1048576
check "POST /echo of 10 MiB, twice at once" fetch client-echo2 http3 "echo echo" \
  HATATE_INTEROP_METHOD=POST HATATE_INTEROP_BODY_BYTES=10485760

# the server stops in the middle of an answer, until the client gives up: the
# client makes the file once it has the head of the answer
stalled() {
  fetch client-stalled http3 bytes/1000000000000 &
  local client=$! status
  for _ in $(seq 100); do
    [ -e "$out/client-stalled/bytes/1000000000000" ] && break
    sleep 0.1
  done
  kill -STOP "$server_pid"
  wait "$client"
  status=$?
  stop
  rm -r "$out/client-stalled"
  return "$status"
}
serve http3 stalled
check "a server that falls silent: exit code" status_of stalled
check "a server that falls silent: the client tells how far it got" \
  grep -Eqx 'client: /bytes/1000000000000 is not done: [0-9]+ bytes' "$logs/client-stalled"
check "a server that falls silent: the client tells why the connection ended" \
  grep -qx 'client: connection 1 ended: layer=transport idle timeout' "$logs/client-stalled"

echo "== curl"
serve http3 curl
# get NAME ARGUMENTS...: runs curl; prints the status and the HTTP version
get() {
  local name=$1
  shift
  "$curl" --http3-only --cacert "$certs/cert.pem" --silent --show-error --verbose \
    --max-time 60 --dump-header "$out/$name.head" --output "$out/$name" \
    --write-out '%{response_code} %{http_version}' "$@" 2>"$logs/curl-$name"
}
# header NAME FIELD: the value of a field of the answer
header() { sed -n "s/^$2: \(.*\)\r\$/\1/pI" "$out/$1.head"; }

check "GET: status" equal "$(get get "$origin/10M")" "200 3"
check "GET: content" cmp "$www/10M" "$out/get"
check "HEAD: status" equal "$(get head --head "$origin/10M")" "200 3"
check "HEAD: content-length" equal "$(header head content-length)" 10485760
# curl fails for an answer to HEAD that has content
head_echo() {
  local answer
  answer=$(get head-echo --head "$origin/echo") && equal "$answer" "405 3"
}
check "HEAD /echo: the status of GET, and no content" head_echo
check "404" equal "$(get missing "$origin/none")" "404 3"
check "404 for a path through a file" equal "$(get through "$origin/1K/none")" "404 3"
check "a path above the directory" \
  equal "$(get above --path-as-is "$origin/../certs/priv.key")" "404 3"
check "a method that is not allowed" equal "$(get put --request PUT "$origin/1K")" "405 3"
check "GET /bytes/0" equal "$(get none "$origin/bytes/0")" "200 3"
: >"$out/empty"
check "POST /echo without content: status" \
  equal "$(get echo-empty --data-binary "@$out/empty" "$origin/echo")" "200 3"
check "POST /echo without content: content" equal "$(wc -c <"$out/echo-empty")" 0
check "POST /echo of 1 MiB: status" \
  equal "$(get echo --data-binary "@$www/1M" "$origin/echo")" "200 3"
check "POST /echo of 1 MiB: content" cmp "$www/1M" "$out/echo"
large=$(head -c 6144 /dev/urandom | base64 --wrap=0)
check "a field of 8 KiB: status" \
  equal "$(get fields --header "x-large: $large" "$origin/headers")" "200 3"
check "a field of 8 KiB: value" equal "$(sed -n 's/^x-large: //p' "$out/fields")" "$large"
check "fields over the limit of 16 KiB: no answer" equal \
  "$(get fields-over --header "x-large: $large" --header "x-large: $large" "$origin/headers")" "000 0"
check "fields over the limit of 16 KiB: the stream is reset with H3_MESSAGE_ERROR" \
  grep -q 'reset by server (error 0x10e' "$logs/curl-fields-over"
check "fields over the limit of 16 KiB: server reports HTTP/3 failure" \
  grep -q '^server: layer=h3 the request on stream .* failed:' "$log"
check "fields over the limit of 16 KiB: the server goes on" \
  equal "$(get after "$origin/1K")" "200 3"
check "GET /trailers: status" equal "$(get trailers "$origin/trailers")" "200 3"
check "GET /trailers: content" equal "$(cat "$out/trailers")" "trailers follow"
check "GET /trailers: trailers" \
  equal "$(header trailers x-interop-trailer)" "after the content"
mkdir "$out/parts"
"$curl" --http3-only --cacert "$certs/cert.pem" --silent --show-error --verbose --max-time 60 \
  --parallel --parallel-max 100 --output "$out/parts/part#1" \
  --write-out '%{response_code} %{http_version} %{num_connects}\n' \
  "$origin/part[000-099]" >"$out/parallel" 2>"$logs/curl-parallel"
check "100 requests at once: status" equal "$(grep -c '^200 3 ' "$out/parallel")" 100
check "100 requests at once: content" cmp "$www/1M" <(cat "$out"/parts/part*)
echo "        on $(awk '{ n += $3 } END { print n }' "$out/parallel") connections"

check "the server still runs" kill -0 "$server_pid"

echo "== WebTransport"
# the files of the endpoints: a client has its own, for a server that asks
wt=$www/session
for directory in "$wt" "$client_www/session"; do
  mkdir -p "$directory"
  head -c 1024 /dev/urandom >"$directory/1K"
  head -c 1048576 /dev/urandom >"$directory/1M"
  head -c 10485760 /dev/urandom >"$directory/10M"
  split --number=100 --numeric-suffixes --suffix-length=3 "$directory/1M" "$directory/part"
  for number in $(seq -w 200); do
    head -c $((600 + RANDOM % 399)) /dev/urandom >"$directory/datagram$number"
  done
done
streams="1K 1M 10M $(cd "$wt" && echo part*)" datagrams=$(cd "$wt" && echo datagram*)

# wt_serve TESTCASE NAME [VARIABLE=VALUE...]: starts a WebTransport server
wt_serve() {
  local case=$1 name=$2
  shift 2
  serve "$case" "$name" hatate-wt-interop-server \
    HATATE_INTEROP_DOWNLOADS="$out/server-$name" "$@"
}
# wt_client TESTCASE NAME PATHS [VARIABLE=VALUE...]: runs the WebTransport client
wt_client() {
  local case=$1 name=$2 path urls=
  for path in $3; do urls+="$origin/$path "; done
  shift 3
  mkdir -p "$logs/qlog-client-$name"
  env TESTCASE="$case" REQUESTS="$urls" HATATE_INTEROP_WWW="$client_www" \
    HATATE_INTEROP_DOWNLOADS="$out/client-$name" QLOGDIR="$logs/qlog-client-$name" \
    SSLKEYLOGFILE="$logs/keys-client-$name" "$@" \
    "$programs/hatate-wt-interop-client" 2>"$logs/client-$name"
}
paths() { local file; for file in $1; do echo -n "session/$file "; done; }
# same FILES DIRECTORY DIRECTORY: they have the files, with the same content
same() { local file; for file in $1; do cmp "$2/$file" "$3/$file" || return; done; }
# wt_receive CARRIER FILES: the client asks for the files
wt_receive() {
  rm -rf "$out/client-wt-$1-receive"
  wt_client "transfer-$1-receive" "wt-$1-receive" "$(paths "$2")" &&
    same "$2" "$wt" "$out/client-wt-$1-receive/session"
}
# wt_send CARRIER FILES: the server asks for them, and has saved them all when
# the client is done
wt_send() {
  wt_client transfer "wt-$1-send" session &&
    same "$2" "$client_www/session" "$out/server-wt-$1-send/session"
}

expected=127
check "the WebTransport server refuses a test case of the client" status_of \
  env TESTCASE=transfer-datagram-receive "$programs/hatate-wt-interop-server" 2>"$logs/wt-unknown"
check "the WebTransport client refuses a test case of the server" status_of \
  env TESTCASE=transfer-datagram-send "$programs/hatate-wt-interop-client" 2>"$logs/client-wt-unknown"
check "two servers are not supported" status_of env TESTCASE=transfer-datagram-receive \
  REQUESTS="https://localhost/session/1K https://localhost:4433/session/1M" \
  "$programs/hatate-wt-interop-client" 2>"$logs/client-wt-two-servers"
wt_serve handshake wt-handshake PROTOCOLS="proto-c proto-b proto-a"
check "handshake" wt_client handshake wt-handshake session PROTOCOLS="proto-x proto-a proto-b"
for side in client server; do
  check "handshake: $side reports draft-17 without a browser fallback" \
    grep -Fxq "$side: quic=v1 alpn=h3 wt=draft-ietf-webtrans-http3-17 :protocol=webtransport-h3 browser-draft-02/07=off" "$logs/$side-wt-handshake"
done
# announced NAME: for each side of a connection, how many of the extensions of
# WebTransport its transport parameters have
announced() {
  cat "$logs/qlog-$1"/* | grep '"quic:parameters_set"' |
    awk '{ print gsub(/"max_datagram_frame_size":65535|"reset_stream_at":true/, "") }' | xargs
}
check "handshake: both sides announce datagrams and reset_stream_at" \
  equal "$(announced client-wt-handshake)" "2 2"
check "http3: neither side does" equal "$(announced client-http3)" "0 0"
check "handshake: the client has the first of its protocols that the server has" \
  equal "$(cat "$out/client-wt-handshake/negotiated_protocol.txt")" proto-a
check "handshake: the server has the same protocol" \
  equal "$(cat "$out/server-wt-handshake/negotiated_protocol.txt")" proto-a
expected=1
check "handshake without a common protocol: exit code" \
  status_of wt_client handshake wt-no-protocol session PROTOCOLS=proto-x
check "handshake without a common protocol: the client tells" \
  grep -q '^client: layer=wt .*selects no application protocol' "$logs/client-wt-no-protocol"
check "handshake without a common protocol: the server gets WT_ALPN_ERROR" \
  grep -q '^server: layer=wt a request of connection 2 failed: .*0x817b3dd' "$log"
check "an endpoint that is not there: exit code" \
  status_of wt_client handshake wt-no-endpoint none PROTOCOLS=proto-a
check "an endpoint that is not there: the status is told" \
  grep -q 'refuses the session with the status 404' "$logs/client-wt-no-endpoint"
expected=127
check "two endpoints are not supported" status_of \
  wt_client transfer-datagram-receive wt-two-endpoints "session/1K other/1K"
wt_serve transfer wt-receive
for carrier in unidirectional bidirectional; do
  check "transfer-$carrier-receive: 103 files" wt_receive "$carrier" "$streams"
done
check "transfer-datagram-receive: 200 files" wt_receive datagram "$datagrams"
grep 'asked for again' "$logs/client-wt-datagram-receive" | sed 's/^/        /'
check "transfer-*-receive: the client closes every session" \
  equal "$(grep -c '^server: the session with session is done$' "$log")" 3
check "transfer-*-receive: each peer close includes a success capsule" \
  equal "$(grep -c '^layer=wt peer-close=capsule code=0$' "$log")" 3
expected=1
check "a file that is not there: exit code" status_of wt_client \
  transfer-bidirectional-receive wt-no-file "session/1K session/none"
check "a file that is not there: the client names it" \
  grep -qx 'layer=app none did not come' "$logs/client-wt-no-file"
check "the server goes on after it" wt_receive bidirectional 1M
for carrier in unidirectional bidirectional datagram; do
  files=$streams
  [ "$carrier" = datagram ] && files=$datagrams
  wt_serve "transfer-$carrier-send" "wt-$carrier-send" REQUESTS="$(paths "$files")"
  check "transfer-$carrier-send: $(wc -w <<<"$files") files" wt_send "$carrier" "$files"
  check "transfer-$carrier-send: client receives the success capsule" \
    grep -Fxq 'layer=wt peer-close=capsule code=0' "$logs/client-wt-$carrier-send"
  check "transfer-$carrier-send: the server fails nothing" \
    equal "$(grep -c failed "$log")" 0
done
check "the WebTransport server still runs" kill -0 "$server_pid"

check "no server failed or panicked" \
  equal "$(cat "$logs"/server-* | grep -c 'panicked\|task of .* failed\|it failed with')" 0

[ "$failed" -eq 0 ] && echo "all checks ok" || { echo "$failed checks FAILED"; exit 1; }
