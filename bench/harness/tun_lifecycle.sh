#!/bin/sh
# Run the already-built integration test in private network and mount namespaces.
set -eu
{ test "$#" -eq 1 || test "$#" -eq 2; } && test -x "$1" && { test "$#" -eq 1 || test -x "$2"; } || {
    echo "usage: $0 <linux_tun_lifecycle test binary> [ara-client binary]" >&2; exit 2;
}
exec timeout -k 2s 45s unshare --net --mount --propagation private -- sh -ec '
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
    output=$("$1" --ignored --exact native_linux_tun_batch --nocapture) || { echo "$output"; exit 1; }
    echo "$output"
    test "$(echo "$output" | grep -c "^native_tun_batch .* comparison=VALID physical_gate=NOT_RUN$")" -eq 3
    test "$(ip -o link show | wc -l)" -eq 1
    output=$("$1" --ignored --exact native_linux_tun_direct_vs_tunrs_pair --nocapture) || { echo "$output"; exit 1; }
    echo "$output"
    test "$(echo "$output" | grep -c "$4")" -eq 2
    test "$(ip -o link show | wc -l)" -eq 1
    if test -n "$2"; then
        "$1" --ignored --exact native_linux_lab_route_refuses_exact_existing_row --nocapture
        test "$(ip -o link show | wc -l)" -eq 1
        python3 "$3" "$2"
    fi
' sh "$1" "${2:-}" "$(dirname "$0")/tun_observe.py" '^S24_LOCAL_PAIR_JSON .*,"physical_gate":"NOT_EVALUATED"}$'
