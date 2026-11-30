#!/usr/bin/env bash
# L3-sys (WI-16): EdgeX 4.0.1 core on NATS + device-melsec + in-repo simulators.
# Usage: test/l3sys/run.sh [logdir]   (needs docker, and the NATS core images below)
#        L3SYS_NATS_PORT=14222 test/l3sys/run.sh   when host port 4222 is already in use
#
# The 4.0.1 core images on Docker Hub are built without NATS, so build them once from
# edgex-go v4.0.1 with the NATS tag (its Makefile does the same for its NATS build):
#   git clone --depth 1 --branch v4.0.1 https://github.com/edgexfoundry/edgex-go.git
#   echo 4.0.1 > edgex-go/VERSION   # else the binary reports 0.0.0 and core-keeper refuses the DB migration
#   sed -i 's|^RUN make cmd/core-keeper|RUN make -e ADD_BUILD_TAGS=include_nats_messaging cmd/core-keeper|' \
#     edgex-go/cmd/core-keeper/Dockerfile   # this Dockerfile has no ADD_BUILD_TAGS arg
#   for s in core-keeper core-metadata; do docker build --build-arg ADD_BUILD_TAGS=include_nats_messaging \
#     -f edgex-go/cmd/$s/Dockerfile -t melsec-l3sys/$s:4.0.1-nats edgex-go; done
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
logs="${1:-$(mktemp -d)}"
mkdir -p "$logs" && logs="$(cd "$logs" && pwd)"
export GOTOOLCHAIN="${GOTOOLCHAIN:-go1.27.4}"
export L3SYS_NATS_PORT="${L3SYS_NATS_PORT:-4222}" # host port for NATS; set another if 4222 is taken
pids=()

cleanup() {
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  docker compose -f "$here/docker-compose.yml" logs --no-color >"$logs/core.log" 2>&1 || true
  docker compose -f "$here/docker-compose.yml" down -v >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker compose -f "$here/docker-compose.yml" up -d
timeout 90 bash -c "until curl -fs localhost:59881/api/v3/ping >/dev/null; do sleep 1; done"

(cd "$root" && go build -o "$logs/melsec-plcsim" ./melsec/cmd/melsec-plcsim && make -s cmd/device-melsec/device-melsec)
"$logs/melsec-plcsim" -profile fx3 -tcp 127.0.0.1:15000 >"$logs/sim-fx3.log" 2>&1 & pids+=($!)
"$logs/melsec-plcsim" -profile iqr -tcp 127.0.0.1:15001 >"$logs/sim-iqr.log" 2>&1 & pids+=($!)
# WI-17 sample devices (cmd/device-melsec/samples): q 4E TCP, l ASCII UDP, fx5
"$logs/melsec-plcsim" -profile q -frames 3E,4E -tcp 127.0.0.1:15002 >"$logs/sim-q.log" 2>&1 & pids+=($!)
"$logs/melsec-plcsim" -profile l -code ascii -udp 127.0.0.1:15003 >"$logs/sim-l.log" 2>&1 & pids+=($!)
"$logs/melsec-plcsim" -profile fx5 -tcp 127.0.0.1:15004 >"$logs/sim-fx5.log" 2>&1 & pids+=($!)
# plc-dead: accepts TCP and never answers, so requests hit the client Timeout (REQ-33)
python3 -I -c 'import socket,time
s=socket.create_server(("127.0.0.1",15009)); c=[]
while True: c.append(s.accept())' & pids+=($!)

res="$logs/res" && mkdir -p "$res/profiles" "$res/devices"
cp "$here"/res/profiles/* "$root"/cmd/device-melsec/samples/profiles/* "$res/profiles/"
cp "$here"/res/devices/* "$root"/cmd/device-melsec/samples/devices/* "$res/devices/"
(cd "$root/cmd/device-melsec" && \
  EDGEX_SECURITY_SECRET_STORE=false MESSAGEBUS_TYPE=nats-core MESSAGEBUS_PROTOCOL=tcp MESSAGEBUS_PORT="$L3SYS_NATS_PORT" \
  DEVICE_PROFILESDIR="$res/profiles" DEVICE_DEVICESDIR="$res/devices" \
  exec ./device-melsec -cc "$here/res/common-configuration.yaml" >"$logs/device-melsec.log" 2>&1) & pids+=($!)
# Common config comes from a file, not core-keeper: the SDK applies env overrides to common
# config only when it is loaded from a file (go-mod-bootstrap config.go).
timeout 90 bash -c "until curl -fs localhost:59998/api/v3/ping >/dev/null; do sleep 1; done"
sleep 3 # devices registered, first AutoEvent scheduled

cd "$root" && MELSEC_L3SYS=1 L3SYS_NATS_PORT="$L3SYS_NATS_PORT" go test -count=1 -v -tags include_nats_messaging ./test/l3sys/ 2>&1 | tee "$logs/l3sys-test.txt"
echo "logs: $logs"
