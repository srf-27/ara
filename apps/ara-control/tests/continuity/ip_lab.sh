#!/bin/sh
# Fixed launcher for trusted local Cargo test outputs, never arbitrary WSL commands.
# The synthetic C1 seeds and signed room snapshot belong only to this test fixture.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
test "$$" -eq 1 || test "$#" -eq 2
test "$#" -eq 1 || { test "$#" -eq 2 && test "$1" = --inner; }
worker=$1
if test "$#" -eq 2; then worker=$2; fi
printf '%s\n' "$worker" | grep -Eq '^target/codex/native-linux/(debug|release)/deps/prearranged_process-[0-9a-f]{16}$'
canonical="$(pwd -P)/$worker"
test -f "$canonical"; test -x "$canonical"
# Equality against the expected absolute path rejects symlink escapes and aliases
# anywhere under the checkout, including intermediate components.
test "$(realpath -e -- "$worker")" = "$canonical"

if test "$#" -eq 1; then
    # This trusted PID 1 remains in the initial network namespace as the guard's
    # comparison point. Only the inner process unshares net/mnt.
    test "$$" -eq 1
    /usr/bin/unshare --net --mount --propagation private -- \
        /usr/bin/sh apps/ara-control/tests/continuity/ip_lab.sh --inner "$worker"
    exit
fi

# Even a manual --inner invocation must be a child of this lab's private PID 1.
test "$PPID" -eq 1
tr '\000' '\n' </proc/1/cmdline | grep -Fxq apps/ara-control/tests/continuity/ip_lab.sh
for ns in net mnt; do
    test "$(readlink /proc/thread-self/ns/$ns)" != "$(readlink /proc/1/ns/$ns)"
done
test "$(ip -o link show | wc -l)" -eq 1
test -z "$(ip route show default)"
if test -e /proc/sys/net/ipv6/conf/default/disable_ipv6; then
    echo 1 > /proc/sys/net/ipv6/conf/default/disable_ipv6
fi
mount --bind /dev/net/tun /dev/net/tun
mount -o remount,bind,ro /dev/net/tun
export ARA_TUN_LAB=isolated
ip link set dev lo up

# The pinned descriptor also prevents switching the worker path between
# the last check and execution. No /proc visibility outside this lab's PID tree.
exec 9< "$canonical"
test "$(readlink /proc/self/fd/9)" = "$canonical"
# NET_ADMIN: own VRFs/TUNs. SYS_PTRACE: read local PID 1's ns links.
# No SYS_ADMIN or new privileges in the test executable itself.
setpriv --no-new-privs --bounding-set=-all,+net_admin,+sys_ptrace -- \
    /proc/self/fd/9 --exact file_continuity::ip::linux::wsl_native_ip_worker --ignored --nocapture
exec 9<&-
test "$(ip -o link show | wc -l)" -eq 1
test -z "$(ip route show default)"
