#!/bin/sh
# Run the already-built integration test in private network and mount namespaces.
set -eu
test "$#" -eq 1 && test -x "$1" || { echo "usage: $0 <linux_tun_lifecycle test binary>" >&2; exit 2; }
exec timeout -k 2s 20s unshare --net --mount --propagation private -- sh -ec '
    test "$(readlink /proc/thread-self/ns/net)" != "$(readlink /proc/1/ns/net)"
    test "$(readlink /proc/thread-self/ns/mnt)" != "$(readlink /proc/1/ns/mnt)"
    test "$(ip -o link show | wc -l)" -eq 1
    # A new interface otherwise emits IPv6 discovery traffic during the idle check.
    if test -e /proc/sys/net/ipv6/conf/default/disable_ipv6; then
        echo 1 > /proc/sys/net/ipv6/conf/default/disable_ipv6
    fi
    mount --bind /dev/net/tun /dev/net/tun
    mount -o remount,bind,ro /dev/net/tun
    export ARA_TUN_LAB=isolated
    ARA_TUN_LIFECYCLE_LAB="$(readlink /proc/thread-self/ns/net),$(readlink /proc/thread-self/ns/mnt)"
    export ARA_TUN_LIFECYCLE_LAB
    output=$("$1" --ignored --exact native_linux_tun_lifecycle --nocapture) || { echo "$output"; exit 1; }
    echo "$output"
    echo "$output" | grep -q "^native_tun_lifecycle=PASS "
    test "$(ip -o link show | wc -l)" -eq 1
' sh "$1"
