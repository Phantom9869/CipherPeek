#!/usr/bin/env bash
# Put the CipherPeek relay in a network namespace behind a veth.
# The tunnel then crosses an Ethernet-sized link (MTU 1500), not loopback.
# Needs root. Idempotent. Does not start the proxy.
set -euo pipefail

# Linux network namespaces have no macOS equivalent. Stop before touching sudo.
if [[ "$(uname -s)" != "Linux" ]]; then
  echo "veth round evaluation requires Linux network namespaces (ip netns / ethtool) and is not available on $(uname -s)." >&2
  echo "Use the dashboard replay demo, or run this on Linux/WSL. See docs/MACOS.md and docs/WINDOWS.md." >&2
  exit 1
fi

NS="${CIPHERPEEK_NS:-cp-relay}"
HOST_IF="${CIPHERPEEK_VETH_HOST:-veth-host}"
RELAY_IF="${CIPHERPEEK_VETH_RELAY:-veth-relay}"
HOST_IP="${CIPHERPEEK_HOST_IP:-10.88.0.1}"
RELAY_IP="${CIPHERPEEK_RELAY_IP:-10.88.0.2}"
EGRESS="$(ip route get 1.1.1.1 | awk '{for (i=1;i<=NF;i++) if ($i=="dev") {print $(i+1); exit}}')"

if [[ -z "$EGRESS" ]]; then
  echo "could not find the egress interface" >&2
  exit 1
fi

sudo ip netns del "$NS" 2>/dev/null || true
sudo ip link del "$HOST_IF" 2>/dev/null || true

sudo ip netns add "$NS"
sudo ip link add "$HOST_IF" type veth peer name "$RELAY_IF"
sudo ip link set "$RELAY_IF" netns "$NS"
sudo ip addr add "${HOST_IP}/24" dev "$HOST_IF"
sudo ip link set "$HOST_IF" mtu 1500 up
sudo ip netns exec "$NS" ip addr add "${RELAY_IP}/24" dev "$RELAY_IF"
sudo ip netns exec "$NS" ip link set "$RELAY_IF" mtu 1500 up
# TSO/GSO/GRO present one huge segment to tcpdump. Turn them off so the
# capture is Ethernet-sized frames, which is the point of leaving loopback.
if command -v ethtool >/dev/null; then
  sudo ethtool -K "$HOST_IF" tso off gso off gro off tx off rx off >/dev/null 2>&1 || true
  sudo ip netns exec "$NS" ethtool -K "$RELAY_IF" tso off gso off gro off tx off rx off >/dev/null 2>&1 || true
else
  echo "ethtool is missing; packet lengths may be larger than the MTU" >&2
fi
sudo ip netns exec "$NS" ip link set lo up
sudo ip netns exec "$NS" ip route add default via "$HOST_IP"

sudo sysctl -w net.ipv4.ip_forward=1 >/dev/null
# This VM's legacy filter drops forwarded packets. nft is not enough.
sudo iptables-legacy -C FORWARD -i "$HOST_IF" -o "$EGRESS" -j ACCEPT 2>/dev/null \
  || sudo iptables-legacy -I FORWARD 1 -i "$HOST_IF" -o "$EGRESS" -j ACCEPT
sudo iptables-legacy -C FORWARD -i "$EGRESS" -o "$HOST_IF" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null \
  || sudo iptables-legacy -I FORWARD 2 -i "$EGRESS" -o "$HOST_IF" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
sudo iptables-legacy -t nat -C POSTROUTING -s 10.88.0.0/24 -j MASQUERADE 2>/dev/null \
  || sudo iptables-legacy -t nat -A POSTROUTING -s 10.88.0.0/24 -j MASQUERADE
sudo iptables -t nat -C POSTROUTING -s 10.88.0.0/24 -j MASQUERADE 2>/dev/null \
  || sudo iptables -t nat -A POSTROUTING -s 10.88.0.0/24 -j MASQUERADE

sudo mkdir -p "/etc/netns/${NS}"
if [[ -f /etc/resolv.conf ]]; then
  sudo cp /etc/resolv.conf "/etc/netns/${NS}/resolv.conf"
fi

echo "namespace ${NS}  relay ${RELAY_IP}  host ${HOST_IP}  capture ${HOST_IF}  egress ${EGRESS}"
