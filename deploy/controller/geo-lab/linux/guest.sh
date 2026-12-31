#!/bin/sh
# Only generated, host-disconnected VZ datagram pairs. No NAT, DHCP or default route.
set -eu
role=$(cat /role)
hostname "$role"
if [ "$role" = hub ]; then
    ip addr add 192.0.2.13/32 dev lo
fi
for nic in /sys/class/net/eth*; do
    dev=${nic##*/}
    case "$(cat "$nic/address")" in
        02:00:00:10:01:00) n=1 ;;
        02:00:00:10:02:00) n=5 ;;
        02:00:00:10:03:00) n=9 ;;
        02:00:00:10:01:01) n=2 ;;
        02:00:00:10:02:01) n=6 ;;
        02:00:00:10:03:01) n=10 ;;
        *) exit 1 ;;
    esac
    ip link set "$dev" up
    ip addr add "192.0.2.$n/30" dev "$dev"
    case "$n" in
        1|5) ip route add "192.0.2.$((n+1))/32" dev "$dev" src 192.0.2.13 ;;
        2|6) ip route add 192.0.2.13/32 via "192.0.2.$((n-1))" ;;
    esac
done
ip route
echo 0 > /proc/sys/net/ipv4/ip_forward
echo "forward=$(cat /proc/sys/net/ipv4/ip_forward)"
test "$(cat /proc/sys/net/ipv4/ip_forward)" = 0
chmod 0444 /role
chown -R 65532:65532 /material /kit
cd /tmp
python3 -EsB /guest.py "$role"
