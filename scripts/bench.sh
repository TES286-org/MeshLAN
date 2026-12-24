#!/usr/bin/env bash
# Local throughput benchmark of the overlay against the alternatives a
# tunnel competes with: the loopback copy baseline, a veth pair, the
# kernel layer-2 tunnels (gretap and vxlan), kernel WireGuard, the
# userspace WireGuard (wireguard-go, when installed), and MeshLAN
# plain, offload, and giant modes.
#
#     cargo build --release
#     sudo scripts/bench.sh [seconds-per-test]
#
# The script must run as root: it creates network namespaces,
# virtual links, and TAP devices, and it removes them all on exit.
# Each test moves a TCP stream for the given seconds per direction
# and prints one line of results; the summary lists every test in
# gigabits per second. `iperf3`, `ip`, and `wg` must be installed.
set -euo pipefail
cd "$(dirname "$0")/.."

if [ "$(id -u)" != 0 ]; then
    echo "scripts/bench.sh: must run as root" >&2
    exit 1
fi

MLAN=${MLAN:-./target/release/mlan}
if [ ! -x "$MLAN" ]; then
    echo "scripts/bench.sh: $MLAN is not executable; build it first" >&2
    exit 1
fi

for tool in iperf3 ip wg; do
    command -v "$tool" >/dev/null 2>&1 || {
        echo "scripts/bench.sh: $tool is required" >&2
        exit 1
    }
done

# Seconds each iperf3 client runs.
SECONDS_PER_TEST=${1:-5}

NS_A=mlanbench-a
NS_B=mlanbench-b
RESULTS=$(mktemp)
TMP=$(mktemp -d)
cleanup() {
    for pid in ${SERVER_PIDS:-}; do
        kill "$pid" 2>/dev/null || true
    done
    for ns in "$NS_A" "$NS_B"; do
        ip netns del "$ns" 2>/dev/null || true
    done
    rm -rf "$RESULTS" "$TMP"
}
trap cleanup EXIT

# The underlay: one veth pair between the two namespaces, which every
# tunnel builds on, plus the plain veth baseline of the same shape.
ip netns add "$NS_A"
ip netns add "$NS_B"
ip link add ub-a type veth peer name ub-b
ip link set ub-a netns "$NS_A"
ip link set ub-b netns "$NS_B"
in_a() { ip netns exec "$NS_A" "$@"; }
in_b() { ip netns exec "$NS_B" "$@"; }
in_a ip addr add 198.18.0.1/30 dev ub-a
in_b ip addr add 198.18.0.2/30 dev ub-b
in_a ip link set ub-a up
in_b ip link set ub-b up
in_a ip link set lo up
in_b ip link set lo up

SERVER_PIDS=""

# One iperf3 run: the client inside namespace A connects to
# `connect`; the server listens on `listen_port` inside the namespace
# `server_ns` names. Prints the sender bandwidth in gigabits per
# second.
#
# Both sides run under `timeout`: a tunnel that loses its traffic
# stalls the client in its writes and the server in its listen, and
# the run then reports zero instead of hanging the whole benchmark.
# `timeout` executes its argument, and a shell function is not an
# executable, so both calls run `ip netns exec` — the executor the
# namespace helpers wrap — in its place.
run_iperf() {
    name=$1
    connect=$2
    listen_port=$3
    server_ns=$4
    client_budget=$((SECONDS_PER_TEST * 12 + 30))
    server_budget=$((SECONDS_PER_TEST + 30))
    timeout "$server_budget" ip netns exec "$server_ns" \
        iperf3 -s -1 -p "$listen_port" >/dev/null 2>&1 &
    server=$!
    SERVER_PIDS="$SERVER_PIDS $server"
    sleep 0.2
    output=$(timeout "$client_budget" ip netns exec "$NS_A" \
        iperf3 -c "$connect" -p "$listen_port" -t "$SECONDS_PER_TEST" \
        2>&1 || true)
    wait "$server" 2>/dev/null || true
    # The sender summary line: "... sec <size> GBytes <rate> Gbits/sec
    # sender". Giga first, mega fallback.
    gbits=$(echo "$output" | awk '/sender/ {for (i = 1; i <= NF; i++) {
        if ($i ~ /Gbits\/sec/) print $(i - 1);
        if ($i ~ /Mbits\/sec/) printf "%.3f", $(i - 1) / 1000;
    }}' | head -1)
    if [ -z "$gbits" ]; then
        gbits=0
    fi
    printf '%-12s %s\n' "$name" "$gbits" | tee -a "$RESULTS"
    if [ "$gbits" = "0" ]; then
        # A zero row hides its cause in the discarded streams: the
        # client output and the logs of the participants follow, so a
        # failure needs no rerun to diagnose.
        echo "--- $name: no throughput. The client said:" >&2
        printf '%s\n' "$output" | tail -n 8 >&2
        for log in "$TMP"/*.log; do
            [ -e "$log" ] || continue
            echo "--- $name: last words of $log:" >&2
            tail -n 8 "$log" >&2
        done
    fi
}

# 1. The copy baseline: TCP over the loopback of one namespace, which
# the memory bandwidth bounds.
run_iperf loopback 127.0.0.1 5201 "$NS_A"

# 2. The veth baseline: a plain link, no tunnel, the fastest a
# two-node setup gets.
ip link add pb-a type veth peer name pb-b
ip link set pb-a netns "$NS_A"
ip link set pb-b netns "$NS_B"
in_a ip addr add 198.19.0.1/30 dev pb-a
in_b ip addr add 198.19.0.2/30 dev pb-b
in_a ip link set pb-a up
in_b ip link set pb-b up
run_iperf veth 198.19.0.2 5202 "$NS_B"

# 3. gretap: the kernel layer-2 tunnel.
in_a ip link add gt0 type gretap local 198.18.0.1 remote 198.18.0.2
in_b ip link add gt0 type gretap local 198.18.0.2 remote 198.18.0.1
in_a ip addr add 198.20.0.1/30 dev gt0
in_b ip addr add 198.20.0.2/30 dev gt0
in_a ip link set gt0 up
in_b ip link set gt0 up
run_iperf gretap 198.20.0.2 5203 "$NS_B"

# 4. vxlan: the kernel layer-2 tunnel with the outer UDP header.
in_a ip link add vx0 type vxlan id 42 local 198.18.0.1 remote 198.18.0.2 \
    dstport 4789
in_b ip link add vx0 type vxlan id 42 local 198.18.0.2 remote 198.18.0.1 \
    dstport 4789
in_a ip addr add 198.21.0.1/30 dev vx0
in_b ip addr add 198.21.0.2/30 dev vx0
in_a ip link set vx0 up
in_b ip link set vx0 up
run_iperf vxlan 198.21.0.2 5204 "$NS_B"

# 5. Kernel WireGuard: the layer-3 tunnel every comparison names.
modprobe wireguard 2>/dev/null || true
PRIV_A=$(wg genkey)
PUB_A=$(printf '%s' "$PRIV_A" | wg pubkey)
PRIV_B=$(wg genkey)
PUB_B=$(printf '%s' "$PRIV_B" | wg pubkey)
in_a ip link add wg0 type wireguard
in_b ip link add wg0 type wireguard
in_a wg setconf wg0 <(printf '[Interface]\nListenPort = 5300\nPrivateKey = %s\n[Peer]\nPublicKey = %s\nEndpoint = 198.18.0.2:5301\nAllowedIPs = 10.90.0.2/32\n' "$PRIV_A" "$PUB_B")
in_b wg setconf wg0 <(printf '[Interface]\nListenPort = 5301\nPrivateKey = %s\n[Peer]\nPublicKey = %s\nEndpoint = 198.18.0.1:5300\nAllowedIPs = 10.90.0.1/32\n' "$PRIV_B" "$PUB_A")
in_a ip addr add 10.90.0.1/30 dev wg0
in_b ip addr add 10.90.0.2/30 dev wg0
in_a ip link set wg0 up
in_b ip link set wg0 up
run_iperf wireguard 10.90.0.2 5205 "$NS_B"

# 6. Userspace WireGuard, when the binary is installed.
#
# `wireguard-go` builds its own TUN under the name it is given
# (`tun.CreateTUN` of `tun/tun_linux.go`), so a kernel interface of
# the same name must not exist beforehand: the two would fight over
# the name and the userspace one dies. Each side takes its own name,
# because the uapi socket of wireguard-go is named after the
# interface and one mount namespace serves both network namespaces.
# The `wg` tool reaches the daemon through that socket, so the
# configuration waits for it to appear; a daemon that never opens it
# skips its row with its last words printed, and the rest of the
# benchmark runs on.
if command -v wireguard-go >/dev/null 2>&1; then
    in_a ip link del wg0 2>/dev/null || true
    in_b ip link del wg0 2>/dev/null || true
    WG_NAME_A=wg1a
    WG_NAME_B=wg1b
    wggo_names_ready() {
        [ -S "/var/run/wireguard/$1.sock" ]
    }
    # Foreground: the daemon stays the process this script launched, so
    # the cleanup kill reaches it and the captured log keeps its
    # words. The default mode daemonizes instead — the parent forks a
    # child, hands it the TUN and the uapi socket, redirects the
    # child's output to /dev/null, and exits — and the kill then
    # reaches nobody.
    WG_PROCESS_FOREGROUND=1 LOG_LEVEL=verbose \
        ip netns exec "$NS_A" wireguard-go "$WG_NAME_A" \
        >"$TMP/wireguard-go-a.log" 2>&1 &
    SERVER_PIDS="$SERVER_PIDS $!"
    WG_PROCESS_FOREGROUND=1 LOG_LEVEL=verbose \
        ip netns exec "$NS_B" wireguard-go "$WG_NAME_B" \
        >"$TMP/wireguard-go-b.log" 2>&1 &
    SERVER_PIDS="$SERVER_PIDS $!"
    for _ in $(seq 30); do
        if wggo_names_ready "$WG_NAME_A" && wggo_names_ready "$WG_NAME_B"; then
            break
        fi
        sleep 0.1
    done
    wggo_failed=0
    in_a wg setconf "$WG_NAME_A" <(printf '[Interface]\nListenPort = 5310\nPrivateKey = %s\n[Peer]\nPublicKey = %s\nEndpoint = 198.18.0.2:5311\nAllowedIPs = 10.91.0.2/32\n' "$PRIV_A" "$PUB_B") \
        || wggo_failed=1
    in_b wg setconf "$WG_NAME_B" <(printf '[Interface]\nListenPort = 5311\nPrivateKey = %s\n[Peer]\nPublicKey = %s\nEndpoint = 198.18.0.1:5310\nAllowedIPs = 10.91.0.1/32\n' "$PRIV_B" "$PUB_A") \
        || wggo_failed=1
    in_a ip addr add 10.91.0.1/30 dev "$WG_NAME_A"
    in_b ip addr add 10.91.0.2/30 dev "$WG_NAME_B"
    in_a ip link set "$WG_NAME_A" up
    in_b ip link set "$WG_NAME_B" up
    if [ "$wggo_failed" -ne 0 ]; then
        echo "--- wireguard-go: a side refused its configuration. The daemons said:" >&2
        tail -n 12 "$TMP"/wireguard-go-*.log >&2
        echo "--- wireguard-go: the socket paths, as the host sees them:" >&2
        ls -la /var/run/wireguard /run/wireguard 2>&1 | sed 's/^/  /' >&2
        echo "--- wireguard-go: the socket paths, as namespace $NS_A sees them:" >&2
        ip netns exec "$NS_A" sh -c 'ls -la /var/run/wireguard /run/wireguard' \
            2>&1 | sed 's/^/  /' >&2
        echo "--- wireguard-go: a raw connect probe from inside namespace $NS_A:" >&2
        ip netns exec "$NS_A" python3 - <<'PYEOF' 2>&1 | sed 's/^/  /' >&2
import socket

for path in ("/var/run/wireguard/wg1a.sock", "/run/wireguard/wg1a.sock"):
    s = socket.socket(socket.AF_UNIX)
    try:
        s.connect(path)
        print(path, "connects")
        s.close()
    except OSError as error:
        print(path, "refuses:", error)
PYEOF
        printf '%-12s %s\n' wireguard-go "skipped: the configuration was refused" \
            | tee -a "$RESULTS"
    else
        run_iperf wireguard-go 10.91.0.2 5206 "$NS_B"
    fi
    rm -f "$TMP"/wireguard-go-*.log
else
    printf '%-12s %s\n' wireguard-go "skipped: not installed" | tee -a "$RESULTS"
fi

# 7. MeshLAN in its three modes. The daemons run inside the
# namespaces, with the underlay over the veth pair above and the
# overlay addresses the iperf traffic uses.
mlan_pair() {
    overlay_a=$1
    overlay_b=$2
    port_a=$3
    port_b=$4
    extra=$5
    # The previous pair's TAP must be gone before TUNSETIFF may take
    # the name again: the unregister that follows the daemon's death
    # can lag the kill.
    for _ in $(seq 30); do
        if ! in_a ip link show mlanx >/dev/null 2>&1 \
            && ! in_b ip link show mlany >/dev/null 2>&1; then
            break
        fi
        sleep 0.1
    done
    "$MLAN" genkey --output "$TMP/keys-x.toml" >"$TMP/peer-x.txt"
    "$MLAN" genkey --output "$TMP/keys-y.toml" >"$TMP/peer-y.txt"
    ID_X=$(sed -n 's/^id = "\(.*\)"$/\1/p' "$TMP/peer-x.txt")
    KEM_X=$(sed -n 's/^kem = "\(.*\)"$/\1/p' "$TMP/peer-x.txt")
    ID_Y=$(sed -n 's/^id = "\(.*\)"$/\1/p' "$TMP/peer-y.txt")
    KEM_Y=$(sed -n 's/^kem = "\(.*\)"$/\1/p' "$TMP/peer-y.txt")
    cat >"$TMP/x.toml" <<EOF
[interface]
name = "mlanx"
addresses = ["$overlay_a/24"]
$extra

[underlay]
bind = "198.18.0.1"
port = $port_a
mtu = 1500

[keys]
file = "keys-x.toml"

[[peers]]
id = "$ID_Y"
kem = "$KEM_Y"
endpoint = "198.18.0.2:$port_b"
EOF
    cat >"$TMP/y.toml" <<EOF
[interface]
name = "mlany"
addresses = ["$overlay_b/24"]
$extra

[underlay]
bind = "198.18.0.2"
port = $port_b
mtu = 1500

[keys]
file = "keys-y.toml"

[[peers]]
id = "$ID_X"
kem = "$KEM_X"
EOF
    # The daemons launch through `ip netns exec` directly, not through
    # the namespace helpers: a backgrounded function call keeps the
    # subshell between this script and the daemon, a kill then reaches
    # the subshell only, and the orphaned daemon holds its TAP name and
    # its port until the machine reaps it — the next pair dies at
    # TUNSETIFF with the name busy. The direct call makes `$!` the
    # daemon itself.
    ip netns exec "$NS_A" "$MLAN" run --config "$TMP/x.toml" \
        >"$TMP/daemon-x.log" 2>&1 &
    MLAN_PIDS="$!"
    ip netns exec "$NS_B" "$MLAN" run --config "$TMP/y.toml" \
        >"$TMP/daemon-y.log" 2>&1 &
    MLAN_PIDS="$MLAN_PIDS $!"
    started=1
    for _ in $(seq 50); do
        if in_a ip link show mlanx >/dev/null 2>&1 \
            && in_b ip link show mlany >/dev/null 2>&1; then
            started=0
            break
        fi
        sleep 0.1
    done
    if [ "$started" -ne 0 ]; then
        echo "mlan_pair: the daemons brought no interfaces up in 5s" >&2
    fi
    sleep 0.3
}

mlan_stop() {
    for pid in ${MLAN_PIDS:-}; do
        kill "$pid" 2>/dev/null || true
    done
    wait ${MLAN_PIDS:-} 2>/dev/null || true
    MLAN_PIDS=""
    rm -f "$TMP"/daemon-*.log
}

mlan_pair 198.22.1.1 198.22.1.2 5400 5401 ''
run_iperf mlan-plain 198.22.1.2 5207 "$NS_B"
mlan_stop

mlan_pair 198.22.2.1 198.22.2.2 5410 5411 'offload = true'
run_iperf mlan-offload 198.22.2.2 5208 "$NS_B"
mlan_stop

mlan_pair 198.22.3.1 198.22.3.2 5420 5421 $'offload = true\nmtu = 65478'
run_iperf mlan-giant 198.22.3.2 5209 "$NS_B"
mlan_stop

echo
echo "=== throughput, Gbit/s, TCP, ${SECONDS_PER_TEST}s per test ==="
sort -k2 -rn "$RESULTS" | sed 's/^/  /'
