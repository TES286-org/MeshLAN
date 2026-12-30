#!/usr/bin/env bash
# Kernel-level end-to-end test on Linux: two daemons, two TAP devices,
# one underlay on the loopback, and pings across the overlay. A second
# pair runs two networks per daemon process, one over the IPv6
# loopback and one over the IPv4 loopback. A giant-mode pair measures
# a TCP transfer under a reordering underlay: the loopback's netem
# holds each burst and releases a share early, the reassembly ring
# delivers the frames in completion order, and the retransmitted
# share of the overlay's TCP segments is the number that decides
# whether a delivery hold is worth its delay. A final trio checks
# asymmetric visibility: a hub reaches two spokes, and each spoke sees
# only the hub and never the other spoke.
#
# The script must run as root because the daemon needs CAP_NET_ADMIN
# for the TAP device and the netlink neighbour entries. In CI, run it
# through sudo; the daemon binary must already be built:
#
#     cargo build --workspace
#     sudo scripts/e2e-tap.sh
#
# The layout on the wire matches docs/PROTOCOL.md: each ping packet
# travels as one data packet of the EtherType and payload, encrypted
# with AES-256-GCM.
set -euo pipefail
cd "$(dirname "$0")/.."

if [ "$(id -u)" != 0 ]; then
    echo "scripts/e2e-tap.sh: must run as root" >&2
    exit 1
fi

MLAN=${MLAN:-./target/debug/mlan}
if [ ! -x "$MLAN" ]; then
    echo "scripts/e2e-tap.sh: $MLAN is not executable; build it first" >&2
    exit 1
fi

TMP=$(mktemp -d)
IF_A=mlantesta
IF_B=mlantestb
PORT_A=4770
PORT_B=4771
declare -a DAEMON_PIDS=()

# The host may silence ICMP echo (net.ipv4.icmp_echo_ignore_all); the
# IPv4 liveness probes of this test need the kernel to answer. The
# broadcast probe also needs the kernel to answer broadcast echo, which
# Linux silences by default (net.ipv4.icmp_echo_ignore_broadcasts).
RESTORE_ICMP_ECHO=
if [ "$(cat /proc/sys/net/ipv4/icmp_echo_ignore_all 2>/dev/null)" = "1" ]; then
    echo "scripts/e2e-tap.sh: ICMP echo was silenced; re-enabling it for the test" >&2
    RESTORE_ICMP_ECHO=1
    sysctl -q -w net.ipv4.icmp_echo_ignore_all=0
fi
RESTORE_ICMP_BROADCASTS=$(cat /proc/sys/net/ipv4/icmp_echo_ignore_broadcasts 2>/dev/null || echo 1)
[ "$RESTORE_ICMP_BROADCASTS" = "0" ] || sysctl -q -w net.ipv4.icmp_echo_ignore_broadcasts=0

# Both nodes of this test run on one host, so the overlay addresses
# of the peers are local addresses of this network namespace; the
# kernel drops packets that arrive from one of them as martian
# sources (net.ipv4.conf.*.accept_local). The overlay interfaces also
# need a loose reverse-path check for the same reason.
RESTORE_ACCEPT_LOCAL=$(cat /proc/sys/net/ipv4/conf/all/accept_local)
RESTORE_DEFAULT_RPFILTER=$(cat /proc/sys/net/ipv4/conf/default/rp_filter)
sysctl -q -w net.ipv4.conf.all.accept_local=1
sysctl -q -w net.ipv4.conf.default.rp_filter=0

cleanup() {
    for pid in "${DAEMON_PIDS[@]:-}"; do
        kill "$pid" 2>/dev/null || true
    done
    if [ -n "${RESTORE_QDISC:-}" ]; then
        tc qdisc del dev lo root 2>/dev/null || true
    fi
    if [ -n "$RESTORE_ICMP_ECHO" ]; then
        sysctl -q -w net.ipv4.icmp_echo_ignore_all=1
    fi
    sysctl -q -w net.ipv4.icmp_echo_ignore_broadcasts="$RESTORE_ICMP_BROADCASTS"
    sysctl -q -w net.ipv4.conf.all.accept_local="$RESTORE_ACCEPT_LOCAL"
    sysctl -q -w net.ipv4.conf.default.rp_filter="$RESTORE_DEFAULT_RPFILTER"
    rm -rf "$TMP"
}
trap cleanup EXIT

# Print the state a failure leaves behind: the daemon logs, the
# interfaces, and the neighbour tables. The daemons run verbose in CI
# so the logs carry the per-packet drop reasons.
fail() {
    echo "scripts/e2e-tap.sh: FAIL: $*" >&2
    for log in "$TMP"/*.log "$TMP"/*.txt; do
        [ -f "$log" ] || continue
        echo "---- $log ----" >&2
        cat "$log" >&2
    done
    for iface in "$IF_A" "$IF_B" "${IF_C:-}" "${IF_D:-}" "${IF_C2:-}" "${IF_D2:-}" \
        "${IF_E:-}" "${IF_F:-}" "${IF_H:-}" "${IF_P:-}" "${IF_Q:-}"; do
        [ -n "$iface" ] || continue
        ip link show "$iface" 2>&1 | sed 's/^/    /' >&2
        ip -4 addr show dev "$iface" 2>&1 | sed 's/^/    /' >&2
        ip -6 addr show dev "$iface" 2>&1 | sed 's/^/    /' >&2
        ip route show dev "$iface" 2>&1 | sed 's/^/    /' >&2
        ip -6 route show dev "$iface" 2>&1 | sed 's/^/    /' >&2
        ip neigh show dev "$iface" 2>&1 | sed 's/^/    /' >&2
        cat "/sys/class/net/$iface/statistics/rx_otherhost_dropped" 2>&1 |
            sed "s/^/rx_otherhost_dropped on $iface: /" >&2
    done
    cat /proc/sys/net/ipv4/icmp_echo_ignore_all 2>&1 | sed 's/^/icmp_echo_ignore_all: /' >&2
    for table in raw mangle filter; do
        iptables -t "$table" -S 2>&1 | sed "s/^/iptables-$table: /" >&2
    done
    for iface in "$IF_A" "$IF_B"; do
        sysctl "net.ipv4.conf.$iface.rp_filter" \
            "net.ipv4.conf.$iface.accept_local" 2>&1 | sed 's/^/    /' >&2
    done
    ip route show table local 2>&1 | grep -E '192\.0\.2' | sed 's/^/    /' >&2
    nft list ruleset 2>&1 | head -40 | sed 's/^/    /' >&2
    exit 1
}

# Generate key material and peer stanzas.
"$MLAN" genkey --output "$TMP/keys-a.toml" >"$TMP/peer-a.txt"
"$MLAN" genkey --output "$TMP/keys-b.toml" >"$TMP/peer-b.txt"
ID_A=$(sed -n 's/^id = "\(.*\)"$/\1/p' "$TMP/peer-a.txt")
KEM_A=$(sed -n 's/^kem = "\(.*\)"$/\1/p' "$TMP/peer-a.txt")
ID_B=$(sed -n 's/^id = "\(.*\)"$/\1/p' "$TMP/peer-b.txt")
KEM_B=$(sed -n 's/^kem = "\(.*\)"$/\1/p' "$TMP/peer-b.txt")

cat >"$TMP/a.toml" <<EOF
[interface]
name = "$IF_A"
addresses = ["fe80::1/64", "192.0.2.1/24"]

[underlay]
bind = "127.0.0.1"
port = $PORT_A
mtu = 1500

[keys]
file = "keys-a.toml"

[[peers]]
id = "$ID_B"
kem = "$KEM_B"
endpoint = "127.0.0.1:$PORT_B"
EOF

cat >"$TMP/b.toml" <<EOF
[interface]
name = "$IF_B"
addresses = ["fe80::2/64", "192.0.2.2/24"]

[underlay]
bind = "127.0.0.1"
port = $PORT_B
mtu = 1500

[keys]
file = "keys-b.toml"

[[peers]]
id = "$ID_A"
kem = "$KEM_A"
EOF

"$MLAN" run --verbose --config "$TMP/a.toml" >"$TMP/a.log" 2>&1 &
DAEMON_PIDS+=($!)
"$MLAN" run --verbose --config "$TMP/b.toml" >"$TMP/b.log" 2>&1 &
DAEMON_PIDS+=($!)

# Wait for both interfaces to exist.
for iface in "$IF_A" "$IF_B"; do
    for _ in $(seq 50); do
        if ip link show "$iface" >/dev/null 2>&1; then
            break
        fi
        sleep 0.1
    done
    ip link show "$iface" >/dev/null 2>&1 || fail "$iface did not appear"
done

# Wait until an overlay IPv6 address is present and out of duplicate
# address detection; ping picks no source address until then, and the
# kernel runs the detection for about a second after the assignment.
wait_addr_ready() {
    iface=$1
    address=$2
    for _ in $(seq 50); do
        line=$(ip -6 addr show dev "$iface" | grep " $address/")
        if [ -n "$line" ] && ! printf '%s' "$line" | grep -q tentative; then
            return 0
        fi
        sleep 0.2
    done
    fail "$address on $iface never became usable"
}
wait_addr_ready "$IF_A" fe80::1
wait_addr_ready "$IF_B" fe80::2

wait_ipv4_ready() {
    iface=$1
    address=$2
    for _ in $(seq 50); do
        if ip -4 addr show dev "$iface" | grep -q " $address/"; then
            return 0
        fi
        sleep 0.2
    done
    fail "$address on $iface never became usable"
}

# The overlay MTU is the underlay MTU minus the header budget: 1454.
MTU=$(ip link show "$IF_A" | sed -n 's/.*mtu \([0-9]*\).*/\1/p' | head -1)
[ "$MTU" = 1454 ] || fail "expected MTU 1454, found $MTU"

# The first ping triggers the lazy handshake and loses its first
# request; allow retries.
PING=$(ping -6 -c 5 -W 2 -I "$IF_A" "fe80::2%$IF_A" || true)
echo "$PING" | grep -q ' 0% packet loss' \
    || fail "IPv6 link-local ping lost packets: $PING"

# The IPv4 probes need the peer kernel to answer; record the ICMP
# counters around them, and capture the frames that cross the peer
# interface when tcpdump is available, so a failure localizes its
# break point.
ICMP_BEFORE=$(awk '/^Icmp:/ || /^Ip:/' /proc/net/snmp)
if command -v tcpdump >/dev/null 2>&1; then
    tcpdump -l -nn -e -i "$IF_B" icmp or arp >"$TMP/v4-capture.txt" 2>&1 &
    DAEMON_PIDS+=($!)
fi
PING=$(ping -4 -c 5 -W 2 -I "$IF_A" 192.0.2.2 || true)
ICMP_AFTER=$(awk '/^Icmp:/ || /^Ip:/' /proc/net/snmp)
printf 'IP and ICMP counters before the IPv4 ping:\n%s\n\nIP and ICMP counters after the IPv4 ping:\n%s\n' \
    "$ICMP_BEFORE" "$ICMP_AFTER" >"$TMP/icmp-counters.txt"
echo "$PING" | grep -q ' 0% packet loss' \
    || fail "IPv4 ping lost packets: $PING"

# The kernel neighbour entries the daemons installed are permanent.
NEIGH=$(ip neigh show dev "$IF_A")
echo "$NEIGH" | grep -q 'fe80::2.*PERMANENT' \
    || fail "no permanent IPv6 neighbour entry: $NEIGH"
echo "$NEIGH" | grep -q '192.0.2.2.*PERMANENT' \
    || fail "no permanent IPv4 neighbour entry: $NEIGH"

# A packet that fits the overlay MTU passes; one that does not fails
# with the do-not-fragment flag set.
PING=$(ping -6 -M do -s 1406 -c 3 -W 2 -I "$IF_A" "fe80::2%$IF_A" || true)
echo "$PING" | grep -q ' 0% packet loss' \
    || fail "a 1406-byte payload should fit: $PING"
PING=$(ping -6 -M do -s 1420 -c 1 -W 2 -I "$IF_A" "fe80::2%$IF_A" || true)
if echo "$PING" | grep -q ' 0% packet loss'; then
    fail "a 1420-byte payload should not fit the MTU"
fi

# A limited-broadcast ping exercises the group transport: the ICMP echo
# request carries the broadcast MAC, crosses the overlay as a group
# packet, and B's kernel answers unicast over the proxy-ARP path.
PING=$(ping -4 -b -c 3 -W 2 -I "$IF_A" 255.255.255.255 || true)
echo "$PING" | grep -q ' 0% packet loss' \
    || fail "broadcast ping lost packets: $PING"

# A second pair: two networks per daemon process, the first over the
# IPv6 loopback underlay and the second over the IPv4 loopback. The
# IPv6 underlay carries the larger header budget, so its overlay MTU
# is lower.
IF_C=mlantestc
IF_D=mlantestd
IF_C2=mlantestc2
IF_D2=mlantestd2
PORT_C=4780
PORT_D=4781
PORT_C2=4782
PORT_D2=4783

"$MLAN" genkey --output "$TMP/keys-c.toml" >"$TMP/peer-c.txt"
"$MLAN" genkey --output "$TMP/keys-d.toml" >"$TMP/peer-d.txt"
"$MLAN" genkey --output "$TMP/keys-c2.toml" >"$TMP/peer-c2.txt"
"$MLAN" genkey --output "$TMP/keys-d2.toml" >"$TMP/peer-d2.txt"
ID_C=$(sed -n 's/^id = "\(.*\)"$/\1/p' "$TMP/peer-c.txt")
KEM_C=$(sed -n 's/^kem = "\(.*\)"$/\1/p' "$TMP/peer-c.txt")
ID_D=$(sed -n 's/^id = "\(.*\)"$/\1/p' "$TMP/peer-d.txt")
KEM_D=$(sed -n 's/^kem = "\(.*\)"$/\1/p' "$TMP/peer-d.txt")
ID_C2=$(sed -n 's/^id = "\(.*\)"$/\1/p' "$TMP/peer-c2.txt")
KEM_C2=$(sed -n 's/^kem = "\(.*\)"$/\1/p' "$TMP/peer-c2.txt")
ID_D2=$(sed -n 's/^id = "\(.*\)"$/\1/p' "$TMP/peer-d2.txt")
KEM_D2=$(sed -n 's/^kem = "\(.*\)"$/\1/p' "$TMP/peer-d2.txt")

cat >"$TMP/c.toml" <<EOF
[[network]]
[network.interface]
name = "$IF_C"
addresses = ["fe80::9/64", "192.0.2.9/24"]

[network.underlay]
bind = "::1"
port = $PORT_C
mtu = 1500

[network.keys]
file = "keys-c.toml"

[[network.peers]]
id = "$ID_D"
kem = "$KEM_D"
endpoint = "[::1]:$PORT_D"

[[network]]
[network.interface]
name = "$IF_C2"
addresses = ["fe80::11/64", "192.0.2.11/24"]

[network.underlay]
bind = "127.0.0.1"
port = $PORT_C2
mtu = 1500

[network.keys]
file = "keys-c2.toml"

[[network.peers]]
id = "$ID_D2"
kem = "$KEM_D2"
endpoint = "127.0.0.1:$PORT_D2"
EOF

cat >"$TMP/d.toml" <<EOF
[[network]]
[network.interface]
name = "$IF_D"
addresses = ["fe80::10/64", "192.0.2.10/24"]

[network.underlay]
bind = "::1"
port = $PORT_D
mtu = 1500

[network.keys]
file = "keys-d.toml"

[[network.peers]]
id = "$ID_C"
kem = "$KEM_C"

[[network]]
[network.interface]
name = "$IF_D2"
addresses = ["fe80::12/64", "192.0.2.12/24"]

[network.underlay]
bind = "127.0.0.1"
port = $PORT_D2
mtu = 1500

[network.keys]
file = "keys-d2.toml"

[[network.peers]]
id = "$ID_C2"
kem = "$KEM_C2"
EOF

"$MLAN" run --verbose --config "$TMP/c.toml" >"$TMP/c.log" 2>&1 &
DAEMON_PIDS+=($!)
"$MLAN" run --verbose --config "$TMP/d.toml" >"$TMP/d.log" 2>&1 &
DAEMON_PIDS+=($!)

for iface in "$IF_C" "$IF_D" "$IF_C2" "$IF_D2"; do
    for _ in $(seq 50); do
        if ip link show "$iface" >/dev/null 2>&1; then
            break
        fi
        sleep 0.1
    done
    ip link show "$iface" >/dev/null 2>&1 || fail "$iface did not appear"
done
wait_addr_ready "$IF_C" fe80::9
wait_addr_ready "$IF_D" fe80::10
wait_addr_ready "$IF_C2" fe80::11
wait_addr_ready "$IF_D2" fe80::12

# The IPv6 underlay spends 66 header bytes, the IPv4 one 46.
MTU=$(ip link show "$IF_C" | sed -n 's/.*mtu \([0-9]*\).*/\1/p' | head -1)
[ "$MTU" = 1434 ] || fail "expected MTU 1434 on $IF_C, found $MTU"
MTU=$(ip link show "$IF_C2" | sed -n 's/.*mtu \([0-9]*\).*/\1/p' | head -1)
[ "$MTU" = 1454 ] || fail "expected MTU 1454 on $IF_C2, found $MTU"

PING=$(ping -6 -c 5 -W 2 -I "$IF_C" "fe80::10%$IF_C" || true)
echo "$PING" | grep -q ' 0% packet loss' \
    || fail "IPv6-underlay link-local ping lost packets: $PING"
PING=$(ping -4 -c 5 -W 2 -I "$IF_C2" 192.0.2.12 || true)
echo "$PING" | grep -q ' 0% packet loss' \
    || fail "second-network IPv4 ping lost packets: $PING"

# A third pair runs the offload mode with a giant overlay MTU: the
# virtio net header rides with every frame, TSO super-frames cross
# as segmented bursts whatever the underlay loses, and a TCP transfer
# of two megabytes across the overlay must arrive intact. The MTU
# requests the giant cap: the largest burst that fits below the
# 16-bit IP length boundary with the giant headroom, minus what the
# parity segments and the per-segment headers of the burst form cost
# over a 1500-byte IPv4 underlay.
IF_E=mlanteste
IF_F=mlantestf
PORT_E=4790
PORT_F=4791
GIANT_CAP=60955

command -v python3 >/dev/null 2>&1 \
    || fail "python3 is required for the giant-mode transfer"

"$MLAN" genkey --output "$TMP/keys-e.toml" >"$TMP/peer-e.txt"
"$MLAN" genkey --output "$TMP/keys-f.toml" >"$TMP/peer-f.txt"
ID_E=$(sed -n 's/^id = "\(.*\)"$/\1/p' "$TMP/peer-e.txt")
KEM_E=$(sed -n 's/^kem = "\(.*\)"$/\1/p' "$TMP/peer-e.txt")
ID_F=$(sed -n 's/^id = "\(.*\)"$/\1/p' "$TMP/peer-f.txt")
KEM_F=$(sed -n 's/^kem = "\(.*\)"$/\1/p' "$TMP/peer-f.txt")

cat >"$TMP/e.toml" <<EOF
[interface]
name = "$IF_E"
addresses = ["fe80::13/64", "192.0.2.13/24"]
offload = true
mtu = $GIANT_CAP

[underlay]
bind = "127.0.0.1"
port = $PORT_E
mtu = 1500

[keys]
file = "keys-e.toml"

[[peers]]
id = "$ID_F"
kem = "$KEM_F"
endpoint = "127.0.0.1:$PORT_F"
EOF

cat >"$TMP/f.toml" <<EOF
[interface]
name = "$IF_F"
addresses = ["fe80::14/64", "192.0.2.14/24"]
offload = true
mtu = $GIANT_CAP

[underlay]
bind = "127.0.0.1"
port = $PORT_F
mtu = 1500

[keys]
file = "keys-f.toml"

[[peers]]
id = "$ID_E"
kem = "$KEM_E"
EOF

"$MLAN" run --verbose --config "$TMP/e.toml" >"$TMP/e.log" 2>&1 &
DAEMON_PIDS+=($!)
"$MLAN" run --verbose --config "$TMP/f.toml" >"$TMP/f.log" 2>&1 &
DAEMON_PIDS+=($!)

for iface in "$IF_E" "$IF_F"; do
    for _ in $(seq 50); do
        if ip link show "$iface" >/dev/null 2>&1; then
            break
        fi
        sleep 0.1
    done
    ip link show "$iface" >/dev/null 2>&1 || fail "$iface did not appear"
done
wait_addr_ready "$IF_E" fe80::13
wait_addr_ready "$IF_F" fe80::14

MTU=$(ip link show "$IF_E" | sed -n 's/.*mtu \([0-9]*\).*/\1/p' | head -1)
[ "$MTU" = "$GIANT_CAP" ] || fail "expected MTU $GIANT_CAP on $IF_E, found $MTU"

# The transfer: a Python TCP server on F receives the bytes a client
# on E pushes; the count must match.
TRANSFER=$(
    python3 /dev/stdin <<'PYGIANT' || true
import socket
import threading

size = 2 * 1024 * 1024
result = {}

def serve():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.bind(("192.0.2.14", 9100))
        server.listen(1)
        server.settimeout(30)
        conn, _ = server.accept()
        conn.settimeout(30)
        total = 0
        while True:
            chunk = conn.recv(65536)
            if not chunk:
                break
            total += len(chunk)
        result["total"] = total

thread = threading.Thread(target=serve)
thread.start()
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
    client.settimeout(30)
    client.connect(("192.0.2.14", 9100))
    payload = bytes(65536)
    sent = 0
    while sent < size:
        sent += client.send(payload)
thread.join(60)
print(result.get("total", 0))
PYGIANT
)
echo "$TRANSFER" | grep -q "^$((2 * 1024 * 1024))$" \
    || fail "the giant TCP transfer lost bytes: $TRANSFER"

# The reorder measurement: the same transfer under a reordering
# underlay. The qdisc on the loopback holds each burst-sized UDP-GSO
# datagram a millisecond and releases a share of them early, so the
# bursts arrive out of wire order; the reassembly ring delivers the
# frames in completion order, and what the TCP above the overlay
# makes of the inversion is the number this prints -- the retransmitted
# share of the segments the overlay sent. A share near zero means the
# reordering window of RFC 8985 absorbs the inversion and a delivery
# hold would buy nothing; a high one means the hold is worth its
# delay. The transfer itself must still arrive intact.
giant_transfer() {
    size=$1
    port=$2
    python3 /dev/stdin "$size" "$port" <<'PYREORDER' || true
import socket
import sys
import threading
import time

size = int(sys.argv[1])
port = int(sys.argv[2])
result = {}

def serve():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.bind(("192.0.2.14", port))
        server.listen(1)
        server.settimeout(60)
        conn, _ = server.accept()
        conn.settimeout(60)
        total = 0
        while True:
            chunk = conn.recv(65536)
            if not chunk:
                break
            total += len(chunk)
        result["total"] = total

thread = threading.Thread(target=serve)
thread.start()
started = time.monotonic()
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
    client.settimeout(60)
    client.connect(("192.0.2.14", port))
    payload = bytes(65536)
    sent = 0
    while sent < size:
        sent += client.send(payload)
thread.join(90)
result["seconds"] = time.monotonic() - started
print(result.get("total", 0))
print("%.2f" % result.get("seconds", 0.0))
PYREORDER
}

# The kernel's TCP counters of this namespace: retransmitted segments
# and sent segments, the two lines of /proc/net/snmp's Tcp entry.
tcp_retrans_out() {
    awk '/^Tcp:/ {print $13, $12}' /proc/net/snmp | tail -1
}

REORDER_SIZE=$((64 * 1024 * 1024))
port=9201
for percent in 25 50; do
    tc qdisc add dev lo root netem delay 1ms reorder "$percent"% 50% \
        || fail "tc could not shape the loopback; is netem available?"
    RESTORE_QDISC=1
    before=$(tcp_retrans_out)
    OUTCOME=$(giant_transfer "$REORDER_SIZE" "$port")
    port=$((port + 1))
    after=$(tcp_retrans_out)
    tc qdisc del dev lo root
    RESTORE_QDISC=
    received=$(printf '%s\n' "$OUTCOME" | sed -n 1p)
    seconds=$(printf '%s\n' "$OUTCOME" | sed -n 2p)
    retrans=$(( $(printf '%s' "$after" | cut -d' ' -f1) \
        - $(printf '%s' "$before" | cut -d' ' -f1) ))
    sent=$(( $(printf '%s' "$after" | cut -d' ' -f2) \
        - $(printf '%s' "$before" | cut -d' ' -f2) ))
    share=$(python3 -c "print(f'{100.0 * $retrans / $sent:.2f}' if $sent else '0.00')")
    echo "scripts/e2e-tap.sh: reorder $percent%: $received of $REORDER_SIZE bytes in ${seconds}s, $retrans of $sent TCP segments retransmitted (${share}%)"
    [ "$received" = "$REORDER_SIZE" ] \
        || fail "the giant TCP transfer lost bytes under ${percent}% reorder: $received"
    python3 -c "import sys; sys.exit(0 if float('$share') < 50.0 else 1)" \
        || fail "the overlay TCP retransmitted ${share}% of its segments under ${percent}% reorder: the inversion is past absorbing"
done

# A final trio checks asymmetric peer visibility: the hub configured
# with both spokes reaches both, each spoke configured only with the
# hub reaches the hub, and neither spoke reaches or even learns the
# other spoke.
IF_H=mlantesth
IF_P=mlantestp
IF_Q=mlantestq
PORT_H=4800
PORT_P=4801
PORT_Q=4802

"$MLAN" genkey --output "$TMP/keys-h.toml" >"$TMP/peer-h.txt"
"$MLAN" genkey --output "$TMP/keys-p.toml" >"$TMP/peer-p.txt"
"$MLAN" genkey --output "$TMP/keys-q.toml" >"$TMP/peer-q.txt"
ID_H=$(sed -n 's/^id = "\(.*\)"$/\1/p' "$TMP/peer-h.txt")
KEM_H=$(sed -n 's/^kem = "\(.*\)"$/\1/p' "$TMP/peer-h.txt")
ID_P=$(sed -n 's/^id = "\(.*\)"$/\1/p' "$TMP/peer-p.txt")
KEM_P=$(sed -n 's/^kem = "\(.*\)"$/\1/p' "$TMP/peer-p.txt")
ID_Q=$(sed -n 's/^id = "\(.*\)"$/\1/p' "$TMP/peer-q.txt")
KEM_Q=$(sed -n 's/^kem = "\(.*\)"$/\1/p' "$TMP/peer-q.txt")

cat >"$TMP/h.toml" <<EOF
[interface]
name = "$IF_H"
addresses = ["192.0.2.21/24"]

[underlay]
bind = "127.0.0.1"
port = $PORT_H
mtu = 1500

[keys]
file = "keys-h.toml"

[[peers]]
id = "$ID_P"
kem = "$KEM_P"
endpoint = "127.0.0.1:$PORT_P"

[[peers]]
id = "$ID_Q"
kem = "$KEM_Q"
endpoint = "127.0.0.1:$PORT_Q"
EOF

cat >"$TMP/p.toml" <<EOF
[interface]
name = "$IF_P"
addresses = ["192.0.2.22/24"]

[underlay]
bind = "127.0.0.1"
port = $PORT_P
mtu = 1500

[keys]
file = "keys-p.toml"

[[peers]]
id = "$ID_H"
kem = "$KEM_H"
endpoint = "127.0.0.1:$PORT_H"
EOF

cat >"$TMP/q.toml" <<EOF
[interface]
name = "$IF_Q"
addresses = ["192.0.2.23/24"]

[underlay]
bind = "127.0.0.1"
port = $PORT_Q
mtu = 1500

[keys]
file = "keys-q.toml"

[[peers]]
id = "$ID_H"
kem = "$KEM_H"
endpoint = "127.0.0.1:$PORT_H"
EOF

"$MLAN" run --verbose --config "$TMP/h.toml" >"$TMP/h.log" 2>&1 &
DAEMON_PIDS+=($!)
"$MLAN" run --verbose --config "$TMP/p.toml" >"$TMP/p.log" 2>&1 &
DAEMON_PIDS+=($!)
"$MLAN" run --verbose --config "$TMP/q.toml" >"$TMP/q.log" 2>&1 &
DAEMON_PIDS+=($!)

for iface in "$IF_H" "$IF_P" "$IF_Q"; do
    for _ in $(seq 50); do
        if ip link show "$iface" >/dev/null 2>&1; then
            break
        fi
        sleep 0.1
    done
    ip link show "$iface" >/dev/null 2>&1 || fail "$iface did not appear"
done
wait_ipv4_ready "$IF_H" 192.0.2.21
wait_ipv4_ready "$IF_P" 192.0.2.22
wait_ipv4_ready "$IF_Q" 192.0.2.23

# The host's link policy can rewrite a fresh TAP device's MAC just
# after creation; wait past the daemon's half-second watch period for
# the redeclaration handshake to settle before the pings start.
sleep 1

PING=$(ping -4 -c 5 -W 2 -I "$IF_H" 192.0.2.22 || true)
echo "$PING" | grep -q ' 0% packet loss' \
    || fail "the hub could not reach spoke P: $PING"
PING=$(ping -4 -c 5 -W 2 -I "$IF_H" 192.0.2.23 || true)
echo "$PING" | grep -q ' 0% packet loss' \
    || fail "the hub could not reach spoke Q: $PING"
PING=$(ping -4 -c 5 -W 2 -I "$IF_P" 192.0.2.21 || true)
echo "$PING" | grep -q ' 0% packet loss' \
    || fail "spoke P could not reach the hub: $PING"
PING=$(ping -4 -c 5 -W 2 -I "$IF_Q" 192.0.2.21 || true)
echo "$PING" | grep -q ' 0% packet loss' \
    || fail "spoke Q could not reach the hub: $PING"

PING=$(timeout 4 ping -4 -c 1 -W 1 -I "$IF_P" 192.0.2.23 || true)
if echo "$PING" | grep -q ' 0% packet loss'; then
    fail "spoke P reached spoke Q: $PING"
fi
PING=$(timeout 4 ping -4 -c 1 -W 1 -I "$IF_Q" 192.0.2.22 || true)
if echo "$PING" | grep -q ' 0% packet loss'; then
    fail "spoke Q reached spoke P: $PING"
fi

NEIGH_H=$(ip neigh show dev "$IF_H")
echo "$NEIGH_H" | grep -q '192.0.2.22.*PERMANENT' \
    || fail "the hub lacks spoke P's neighbour entry: $NEIGH_H"
echo "$NEIGH_H" | grep -q '192.0.2.23.*PERMANENT' \
    || fail "the hub lacks spoke Q's neighbour entry: $NEIGH_H"
NEIGH_P=$(ip neigh show dev "$IF_P")
echo "$NEIGH_P" | grep -q '192.0.2.21.*PERMANENT' \
    || fail "spoke P lacks the hub's neighbour entry: $NEIGH_P"
if echo "$NEIGH_P" | grep -q '192.0.2.23.*PERMANENT'; then
    fail "spoke P learned spoke Q's neighbour entry: $NEIGH_P"
fi
NEIGH_Q=$(ip neigh show dev "$IF_Q")
echo "$NEIGH_Q" | grep -q '192.0.2.21.*PERMANENT' \
    || fail "spoke Q lacks the hub's neighbour entry: $NEIGH_Q"
if echo "$NEIGH_Q" | grep -q '192.0.2.22.*PERMANENT'; then
    fail "spoke Q learned spoke P's neighbour entry: $NEIGH_Q"
fi

echo "scripts/e2e-tap.sh: PASS"
