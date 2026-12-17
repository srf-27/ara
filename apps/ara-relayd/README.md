# Local UDP forwarding session

`ara-relayd --bind 127.0.0.1:0` reads verified directional bindings from
standard input. Each line is:

```text
source_addr destination_addr inbound_handle inbound_key outbound_handle outbound_key
```

Use numeric loopback socket addresses of the same IP family as the listener,
decimal handles, and 64 hex characters
per key. Supply a fresh unique key for every direction and every launch: replay
state is not persistent. Pass keys through a private input stream, not command
arguments or logs. The process prints the bound address after config validation
and stops after 60 seconds or Ctrl+C.

This is the local forwarding entrypoint, not Internet relay provisioning.
Remote listeners remain disabled until the daemon has authenticated address
verification and allocation refresh. Run the executable-level three-socket test
with `cargo +1.95.0 test --locked -p ara-relayd --test relay`; it does not
measure NIC performance or demonstrate cross-host continuity.
