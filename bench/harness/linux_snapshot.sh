#!/bin/bash
# Called after CI has isolated /run, /opt, networking and processes and dropped privileges.
set -euo pipefail
test "$(id -u)" -ne 0
test "$(findmnt -n -o SOURCE --mountpoint /opt)" = ara-test-install
test "$(findmnt -n -o SOURCE --mountpoint /run)" = ara-snapshot-test
python3 bench/harness/linux_snapshot.py "$1"
install -m 0755 "$2/ara-client" "$2/ara-desktop" /opt/ara/
sha256sum /opt/ara/ara-{client,desktop}
for mode in offline owned; do
    export HOME="/opt/ara/$mode"
    export XDG_RUNTIME_DIR="/run/ara/$(id -u)/$mode"
    mkdir -m 0700 "$HOME" "$XDG_RUNTIME_DIR"
    GDK_BACKEND=x11 GTK_A11Y=always LIBGL_ALWAYS_SOFTWARE=1 \
        timeout 75s dbus-run-session -- xvfb-run -a -s "-screen 0 1280x900x24 -nolisten tcp" \
        python3 bench/harness/linux_desktop.py /opt/ara/ara-desktop "$mode"
done
