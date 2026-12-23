#!/usr/bin/env bash
# Kernel-level end-to-end test on Linux: two daemons, two TAP devices,
# one underlay on the loopback, and pings across the overlay.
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

cleanup() {
    for pid in "${DAEMON_PIDS[@]:-}"; do
        kill "$pid" 2>/dev/null || true
    done
    rm -rf "$TMP"
}
trap cleanup EXIT

fail() {
    echo "scripts/e2e-tap.sh: FAIL: $*" >&2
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

"$MLAN" run --config "$TMP/a.toml" >"$TMP/a.log" 2>&1 &
DAEMON_PIDS+=($!)
"$MLAN" run --config "$TMP/b.toml" >"$TMP/b.log" 2>&1 &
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

# The overlay MTU is the underlay MTU minus the header budget: 1454.
MTU=$(ip link show "$IF_A" | sed -n 's/.*mtu \([0-9]*\).*/\1/p' | head -1)
[ "$MTU" = 1454 ] || fail "expected MTU 1454, found $MTU"

# The first ping triggers the lazy handshake and loses its first
# request; allow retries.
pings() {
    ping -6 -c 5 -W 2 -I "$1" "fe80::2%$IF_A" 2>&1
}
PING=$(ping -6 -c 5 -W 2 -I "$IF_A" "fe80::2%$IF_A" || true)
echo "$PING" | grep -q ' 0% packet loss' \
    || fail "IPv6 link-local ping lost packets: $PING"
PING=$(ping -4 -c 5 -W 2 -I "$IF_A" 192.0.2.2 || true)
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

echo "scripts/e2e-tap.sh: PASS"
