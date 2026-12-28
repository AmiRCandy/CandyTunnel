#!/usr/bin/env bash
# End-to-end CandyTunnel benchmark in two network namespaces.
#
# Measures ping p50/p95/p99 (idle and under iperf3 load) and iperf3 throughput
# for 1 and 8 streams. Optionally compares BIN_BEFORE vs BIN_AFTER.
#
# Requirements: root, iproute2, iperf3, ping, and a working TUN device.
# Usage:
#   sudo BIN_AFTER=./target/release/candy-tunnel ./scripts/bench_netns.sh
#   sudo BIN_BEFORE=/path/to/old BIN_AFTER=/path/to/new ./scripts/bench_netns.sh
set -euo pipefail

BIN_AFTER="${BIN_AFTER:-./target/release/candy-tunnel}"
BIN_BEFORE="${BIN_BEFORE:-}"
LOSS_LIST="${LOSS_LIST:-0 1 3}"
DELAY_MS="${DELAY_MS:-40}"
JITTER_MS="${JITTER_MS:-5}"
RATE="${RATE:-}"
PING_COUNT="${PING_COUNT:-50}"
IPERF_SECS="${IPERF_SECS:-8}"
OUT_DIR="${OUT_DIR:-/tmp/candy-bench}"

NS_CLI=candy-cli
NS_SRV=candy-srv
VETH_CLI=veth-cli
VETH_SRV=veth-srv
CLI_IP=10.200.0.1
SRV_IP=10.200.0.2
TUN_CLI=10.66.0.2
TUN_SRV=10.66.0.1

need() { command -v "$1" >/dev/null || { echo "missing $1"; exit 1; }; }
need ip; need ping; need iperf3; need python3; need timeout

if [[ $EUID -ne 0 ]]; then
  echo "run as root"; exit 1
fi
if [[ ! -x "$BIN_AFTER" ]]; then
  echo "BIN_AFTER not executable: $BIN_AFTER"; exit 1
fi
if [[ -n "$BIN_BEFORE" && ! -x "$BIN_BEFORE" ]]; then
  echo "BIN_BEFORE not executable: $BIN_BEFORE"; exit 1
fi

if [[ -n "${OUT_DIR_SET:-}" || "$OUT_DIR" != "/tmp/candy-bench" ]]; then
  if [[ -e "$OUT_DIR" ]]; then
    echo "refusing pre-existing OUT_DIR $OUT_DIR"; exit 1
  fi
  mkdir -m 700 "$OUT_DIR"
else
  OUT_DIR="$(mktemp -d /tmp/candy-bench.XXXXXX)"
fi

cleanup() {
  ip netns pids "$NS_CLI" 2>/dev/null | xargs -r kill 2>/dev/null || true
  ip netns pids "$NS_SRV" 2>/dev/null | xargs -r kill 2>/dev/null || true
  ip netns del "$NS_CLI" 2>/dev/null || true
  ip netns del "$NS_SRV" 2>/dev/null || true
  ip link del "$VETH_CLI" 2>/dev/null || true
}
trap cleanup EXIT

setup_net() {
  cleanup
  ip netns add "$NS_CLI"
  ip netns add "$NS_SRV"
  ip link add "$VETH_CLI" type veth peer name "$VETH_SRV"
  ip link set "$VETH_CLI" netns "$NS_CLI"
  ip link set "$VETH_SRV" netns "$NS_SRV"
  ip netns exec "$NS_CLI" ip addr add "$CLI_IP/24" dev "$VETH_CLI"
  ip netns exec "$NS_SRV" ip addr add "$SRV_IP/24" dev "$VETH_SRV"
  ip netns exec "$NS_CLI" ip link set lo up
  ip netns exec "$NS_SRV" ip link set lo up
  ip netns exec "$NS_CLI" ip link set "$VETH_CLI" up
  ip netns exec "$NS_SRV" ip link set "$VETH_SRV" up
  ip netns exec "$NS_CLI" sysctl -qw net.ipv4.ip_forward=1
  ip netns exec "$NS_SRV" sysctl -qw net.ipv4.ip_forward=1
}

apply_netem() {
  local loss="$1"
  local spec="delay ${DELAY_MS}ms ${JITTER_MS}ms distribution normal loss ${loss}%"
  if [[ -n "$RATE" ]]; then
    spec="$spec rate $RATE"
  fi
  local errf="$OUT_DIR/netem.err"
  if ! ip netns exec "$NS_CLI" tc qdisc replace dev "$VETH_CLI" root netem $spec 2>"$errf"; then
    echo "WARNING: tc netem unavailable ($(tr '\n' ' ' <"$errf")); continuing without delay/loss"
    ip netns exec "$NS_CLI" tc qdisc del dev "$VETH_CLI" root 2>/dev/null || true
    return 0
  fi
  if ! ip netns exec "$NS_SRV" tc qdisc replace dev "$VETH_SRV" root netem $spec 2>"$errf"; then
    echo "WARNING: server netem failed; removing partial shaping"
    ip netns exec "$NS_CLI" tc qdisc del dev "$VETH_CLI" root 2>/dev/null || true
    return 0
  fi
}

write_cfg() {
  local role="$1" path="$2"
  local real peer spoof peer_spoof tun_ip tun_peer
  if [[ "$role" == client ]]; then
    real=$CLI_IP; peer=$SRV_IP; spoof=8.8.4.4; peer_spoof=1.2.3.4
    tun_ip=$TUN_CLI; tun_peer=$TUN_SRV
  else
    real=$SRV_IP; peer=$CLI_IP; spoof=1.2.3.4; peer_spoof=8.8.4.4
    tun_ip=$TUN_SRV; tun_peer=$TUN_CLI
  fi
  local iface
  if [[ "$role" == client ]]; then iface=$VETH_CLI; else iface=$VETH_SRV; fi
  cat > "$path" <<EOF
role = "$role"
real_ip = "$real"
peer_real_ip = "$peer"
spoofed_ip = "$spoof"
peer_spoofed_ip = "$peer_spoof"
spoofed_ip_pool = []
uplink_protocol = "udp"
downlink_protocol = "udp"
data_port = 51820
icmp_id = 0x4321
pre_shared_key = "bench-psk-not-for-production-use-32b"
enable_xor = false
enable_multiplex = true
multiplex_flush_ms = 1
enable_fec = false
perf_mode = "latency"
auto_tune = false
tunnel_count = 2
mtu = 1380
tun_mtu = 1380
channel_capacity = 128
io_channel_capacity = 256
interface = "$iface"
tun_name = "candy0"
tun_ip = "$tun_ip"
tun_peer_ip = "$tun_peer"
tun_netmask = "255.255.255.252"
forward_ports = []
log_level = "warn"
auto_mtu = true
path_mtu = 1500
mux_immediate = true
drop_oldest = true
EOF
}

pct() {
  # stdin: one latency sample per line. args: percentile 0-100
  local p="$1"
  sort -n | awk -v p="$p" '
    { a[NR]=$1 }
    END {
      if (NR==0) { print "nan"; exit }
      idx = int((p/100)*(NR-1))+1
      print a[idx]
    }'
}

run_ping() {
  local label="$1"
  ip netns exec "$NS_CLI" ping -c "$PING_COUNT" -i 0.2 -W 2 "$TUN_SRV" \
    | awk -F'[= ]' '/time=/{print $(NF-1)}' > "$OUT_DIR/${label}.ping" || true
  local n p50 p95 p99
  n=$(wc -l < "$OUT_DIR/${label}.ping" | tr -d ' ')
  p50=$(pct 50 < "$OUT_DIR/${label}.ping")
  p95=$(pct 95 < "$OUT_DIR/${label}.ping")
  p99=$(pct 99 < "$OUT_DIR/${label}.ping")
  echo "$label ping samples=$n p50=${p50}ms p95=${p95}ms p99=${p99}ms"
}

run_iperf() {
  local label="$1" streams="$2"
  if [[ -f "$OUT_DIR/iperf-srv.pid" ]]; then
    kill "$(cat "$OUT_DIR/iperf-srv.pid")" 2>/dev/null || true
  fi
  sleep 0.2
  ip netns exec "$NS_SRV" iperf3 -s -1 -D --logfile "$OUT_DIR/${label}.iperf-srv.log" || true
  ip netns exec "$NS_SRV" pidof iperf3 > "$OUT_DIR/iperf-srv.pid" || true
  sleep 0.3
  ip netns exec "$NS_CLI" timeout $((IPERF_SECS + 8)) iperf3 -c "$TUN_SRV" -P "$streams" -t "$IPERF_SECS" -J \
    > "$OUT_DIR/${label}.iperf${streams}.json" || true
  python3 - "$OUT_DIR/${label}.iperf${streams}.json" "$label" "$streams" <<'PY' || true
import json,sys
path,label,streams=sys.argv[1],sys.argv[2],sys.argv[3]
try:
    d=json.load(open(path))
    bps=d["end"]["sum_received"]["bits_per_second"]
    print(f"{label} iperf3 streams={streams} recv={bps/1e6:.2f} Mbit/s")
except Exception as e:
    print(f"{label} iperf3 streams={streams} FAILED ({e})")
PY
}

run_one() {
  local tag="$1" bin="$2" loss="$3"
  local label="${tag}-loss${loss}"
  echo "=== $label bin=$bin ==="
  setup_net
  apply_netem "$loss"
  write_cfg server "$OUT_DIR/server.toml"
  write_cfg client "$OUT_DIR/client.toml"
  ip netns exec "$NS_SRV" "$bin" --config "$OUT_DIR/server.toml" --log-level warn \
    > "$OUT_DIR/${label}.server.log" 2>&1 &
  sleep 0.4
  ip netns exec "$NS_CLI" "$bin" --config "$OUT_DIR/client.toml" --log-level warn \
    > "$OUT_DIR/${label}.client.log" 2>&1 &
  # Wait for TUN addresses.
  local ready=0
  for i in $(seq 1 40); do
    if ip netns exec "$NS_CLI" ping -c 1 -W 1 "$TUN_SRV" >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 0.25
  done
  if [[ "$ready" -ne 1 ]]; then
    echo "$label tunnel did not become ready"
    tail -20 "$OUT_DIR/${label}.server.log" || true
    tail -20 "$OUT_DIR/${label}.client.log" || true
    return 1
  fi
  run_ping "${label}-idle"
  ip netns exec "$NS_SRV" iperf3 -s -D --logfile "$OUT_DIR/${label}.iperf-load-srv.log" || true
  sleep 0.2
  ip netns exec "$NS_CLI" iperf3 -c "$TUN_SRV" -P 4 -t $((PING_COUNT / 4 + 4)) \
    > "$OUT_DIR/${label}.iperf-load.log" 2>&1 &
  local load_pid=$!
  sleep 0.5
  run_ping "${label}-load"
  wait "$load_pid" || true
  # Keep the same tunnel session for throughput measurements.
  sleep 0.3
  run_iperf "$label" 1
  run_iperf "$label" 8
}

echo "CandyTunnel netns bench  delay=${DELAY_MS}ms±${JITTER_MS}ms  losses=${LOSS_LIST}"
echo "results in $OUT_DIR"
for loss in $LOSS_LIST; do
  if [[ -n "$BIN_BEFORE" && -x "$BIN_BEFORE" ]]; then
    run_one before "$BIN_BEFORE" "$loss"
  fi
  run_one after "$BIN_AFTER" "$loss"
done
echo "done"
