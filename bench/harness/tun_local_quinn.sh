#!/bin/sh
# Run the built C1/Raw UDP integration test in a new private Linux TUN lab.
set -eu
{ test "$#" -eq 1 && test -x "$1" && test -c /dev/net/tun; } || {
    echo "usage: $0 <built local_raw_quinn test binary; requires existing /dev/net/tun>" >&2
    exit 2
}
binary=$(realpath -- "$1")
exec timeout -k 2s 15s unshare --net --mount --propagation private -- sh -ec '
    test "$(readlink /proc/thread-self/ns/net)" != "$(readlink /proc/1/ns/net)"
    test "$(readlink /proc/thread-self/ns/mnt)" != "$(readlink /proc/1/ns/mnt)"
    loop_only() {
        links=$(ip -o link show)
        test "$(printf "%s\n" "$links" | wc -l)" -eq 1
        printf "%s\n" "$links" | grep -q ": lo:"
        test -z "$(ip -4 route show default)"
        test -z "$(ip -6 route show default)"
    }
    loop_only
    if test -e /proc/sys/net/ipv6/conf/default/disable_ipv6; then
        echo 1 > /proc/sys/net/ipv6/conf/default/disable_ipv6
    fi
    ip link set dev lo up
    mount --bind /dev/net/tun /dev/net/tun
    mount -o remount,bind,ro /dev/net/tun
    export ARA_TUN_LAB=isolated
    result=$("$1" --ignored --exact native_linux_tun_to_bound_quinn_udp --nocapture) || {
        printf "%s\n" "$result"
        exit 1
    }
    printf "%s\n" "$result"
    printf "%s\n" "$result" | grep -Fq "native_c4_kernel_tun=PASS c1_c3_udp_both_directions=PASS" || {
        echo "missing native TUN and QUIC test evidence" >&2
        exit 1
    }
    loop_only
    echo "private_links_and_routes_restored=PASS"
' sh "$binary"
