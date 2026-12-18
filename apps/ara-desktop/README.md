# Ara Desktop

The desktop opens disconnected by default. Demo data appears only when you choose
demo mode.

## Linux: start a local read-only service

Install the matching native ELF binaries **ara-desktop** and **ara-client** next
to each other in a trusted directory (owned by you or root and not writable by
the group or other users). The opt-in command is:

    ara-desktop --start-readonly-daemon

This option requires a non-root Linux user, procfs, pidfds, and
CLOSE_RANGE_CLOEXEC (Linux 5.11+). A system administrator or trusted installer
must already have provisioned /run/ara as root-owned and not writable by other
users, and /run/ara/<uid> as that user's private mode-0700 directory. The app
does not create these directories or replace any existing control socket. A
missing prerequisite leaves the desktop disconnected.

The native desktop owns this instance of ara-client and disconnects it on normal
exit. The instance reports only its own idle state, with no joined room,
connected peers, active transfers, or measured traffic. It cannot join a room or
transfer files. It does not report or resume another daemon's tasks.
The separate --daemon-pid <pid> option still connects only to a live daemon ID
provided by a trusted local launcher and never stops that daemon.
