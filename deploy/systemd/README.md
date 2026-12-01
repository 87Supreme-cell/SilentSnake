# systemd units

No unit ships yet, and none is needed. SilentSnake runs without a background daemon (ADR-0003 decision 2).

**Privilege model.**
- The admin grants `CAP_NET_RAW` once, with `sudo setcap cap_net_raw=ep` on the capture binary (`release/install.sh`).
- `silentsnake-api` holds no capability and refuses to start with any. It starts the capture engine as a child process.
- Never run either as root.

**If a unit is added later** (for example, an optional user unit for autostart), it must keep that model:
- **No `NoNewPrivileges` on the API.** NNP voids the capture binary's file capability when the API starts it.
- **No `AmbientCapabilities` for the API.** `privilege.go` refuses any capability.
- **Keep `CAP_NET_RAW` in the bounding set.** Don't empty `CapabilityBoundingSet`, or the child's file capability can't take effect.
- **Sandboxing is welcome otherwise:** `ProtectSystem=strict`, `ProtectHome=read-only` plus a `ReadWritePaths` for `$XDG_DATA_HOME/silentsnake`, `PrivateTmp`, and `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_PACKET AF_NETLINK`.

Any unit is Ronin's decision and needs the adversary re-test.
