# ADR-0003: Mutual API authentication and a separate capture service

- **Status:** accepted in principle (Ronin, 2026-12-01): mutual HMAC handshake for ADV-0034, separate capture service for ADV-0035. Open items below need Ronin's approval before they are built.
- **Traces to:** CLAUDE.md §4 ("REST API binds `127.0.0.1` only, token-authenticated"; "use `CAP_NET_RAW`/`CAP_BPF` on the capture binary only"); `dependencies.json` > `threat_model` ("local API abuse": bind 127.0.0.1 only, token auth; "privilege escalation": never root, capture caps on the capture binary only, systemd sandboxing); `silentsnake.yaml` > `llm.providers.local` (`bind_address: 127.0.0.1`, `port: 8765`); findings ADV-0034, ADV-0035 (docs/security/findings.md).

## Context

The 2026-11-26 pentest blocked the API milestone with two high findings:

- **ADV-0034.** A TCP port on loopback has no owner. Another local user who binds `[::1]:8765` (the API listened on IPv4 only) or `127.0.0.1:8765` while the API is down receives `Bearer <token>` from every client and can serve forged data. Nothing in a bearer scheme authenticates the server.
- **ADV-0035.** The API spawns the capture engine. Under `NoNewPrivileges` the engine's file capability is ignored, so the API had to hold `CAP_NET_RAW` (ambient) to pass it on. The network-facing HTTP process therefore held a raw-socket capability, and it accepted any other capability or group 0 it was given.

## Decision 1: mutual challenge-response; the long-term token never crosses the socket

Transport stays as specified: HTTP on `127.0.0.1:8765`. The token in `config/api-token` (0600) becomes a pre-shared key, used only as an HMAC-SHA256 key. Go side: stdlib `crypto/hmac`, `crypto/sha256`.

1. **Client challenge.** The client sends `GET /v1/auth/challenge?client_nonce=<64 hex>`. No credential is needed. This request has its own small rate-limit bucket and a cap on outstanding nonces.
2. **Server proves itself first.** The server replies with `server_nonce` (32 random bytes, single use, 30 s TTL) and `server_proof = HMAC(token, "silentsnake.api/1 server" ‖ client_nonce ‖ server_nonce)`. The client verifies it in constant time. **If it doesn't match, the client stops, sends nothing else, and raises an alert:** it is not talking to the real API.
3. **Client proves itself.** The client sends `GET /v1/auth/session` with `Authorization: SilentSnake-HMAC nonce=<server_nonce>, proof=<HMAC(token, "silentsnake.api/1 client" ‖ server_nonce ‖ client_nonce)>`. The server consumes the nonce and returns a random session bearer (32 bytes, in memory only, 10 min idle TTL, a capped number of sessions). Every other endpoint, including `/v1/stream`, takes `Authorization: Bearer <session>`.
4. **Hardening that ships with it:**
   - The API also binds `[::1]:8765` and refuses every request there, so the IPv6 port can't be squatted.
   - `localhost` is removed from the accepted Host values, and clients must use the literal `127.0.0.1`.
   - The old `Bearer <long-term token>` scheme is removed. The only client is the in-repo dashboard, which changes in the same PR, and `docs/api/rest-api.md` documents the change.

**What this protects against:**
- An impostor on the port, whether by squatting or by binding while the API is down, can't produce `server_proof`, so it never receives a client proof or any secret.
- A replayed client proof is useless, because server nonces are single-use.
- A session bearer leaked later only works until its TTL expires.

**What it doesn't protect against:** a same-user attacker can read the 0600 token file. That's out of scope here, as it already was.

## Decision 2 (revised, Ronin 2026-12-01): admin-granted file capability; the API holds no privileges

Ronin: "The credentialling needs to follow credentialed access controlled by the sudo or admin", and no background daemon is required to install or run SilentSnake. So:

- **Granting the capability.** The admin grants `CAP_NET_RAW` once, with `sudo setcap cap_net_raw=ep` on the capture binary (as `release/install.sh` does). That file capability is the only grant.
- **The API.** The API keeps starting the engine as a child process, holds no capability itself, and refuses to start with any (any uid/gid slot 0, group 0, or any of CapInh, CapPrm, CapEff or CapAmb non-zero). This is `services/api/privilege.go`, which fails closed. The child gains `CAP_NET_RAW` from its own file capability when it starts.
- **No `NoNewPrivileges` on the API.** NNP would void the admin-granted file capability of the child, so the API must not run under it. The capture binary keeps its own guard, which allows only `CAP_NET_RAW`.
- **Before starting the engine,** the API checks the binary: it must be a regular file, owned by root or the user, with neither it nor its directory group- or world-writable (ADV-0043 (3)). The child gets a minimal environment.
- **No service.** No systemd unit, socket mode or background service is needed. Autostart, if ever wanted, is a user choice.

### Superseded first draft: the capture engine as its own service

- **Capture service.** `silentsnake-capture` runs as its own service and is the only process that holds `CAP_NET_RAW`. It writes its JSON event stream to a Unix socket under `$XDG_RUNTIME_DIR/silentsnake/`, which is 0700 and owned by the user.
- **API.** The API connects to that socket as a client and checks `SO_PEERCRED`: the peer's uid must be the API's own uid. It no longer spawns or restarts the engine. It refuses to start if any uid/gid slot is 0, if `Groups:` contains 0, or if any of CapInh, CapPrm, CapEff, CapAmb or CapBnd beyond the default is non-zero. This mirrors `crates/capture/src/privilege.rs`, and it fails closed if `/proc/self/status` can't be parsed.
- **Liveness.** Liveness moves to the API's watchdog (ADV-0039). If no event arrives for 5 s while connected, or the socket disconnects, the engine is shown as `running: false`, with a `stale` or `disconnected` reason and risk points. The API reconnects with backoff. Restarting the engine is the service manager's job.
- **Dev and smoke runs without systemd:** start the setcap'd capture binary and then the API, as two processes.

## Open items

0. **Resolved 2026-12-01.** Items 1 and 3 were dropped with the revision of decision 2. Item 2 was approved: `package:crypto` 3.0.8, which has no dependencies of its own.

1. **(Dropped) Which service unit.** A systemd *user* unit can't grant `AmbientCapabilities`, because the user manager has no capabilities to give. There are two options:
   - **(a) System unit `silentsnake-capture@<user>.service`** with `User=%i`, `AmbientCapabilities=CAP_NET_RAW`, `CapabilityBoundingSet=CAP_NET_RAW`, `NoNewPrivileges=yes`, `ProtectSystem=strict` and `ProtectHome=read-only`. The user installs it once with sudo, as with `setcap` today. The file capability on the binary is then no longer needed.
   - **(b) User unit without `NoNewPrivileges`,** relying on the binary's file capability (`setcap cap_net_raw=ep`, as now).

   **Recommendation: (a).** `NoNewPrivileges` stays on, and the capability is set by the unit the user installed.
2. **Dart HMAC.** The dashboard needs HMAC-SHA256. That means `package:crypto` (dart.dev, BSD-3) pinned in `pubspec.lock`, which is a new dependency under `version_policy`. Hand-rolled HMAC is not an option.
3. **Engine socket mode.** The capture crate gains `--serve <socket>`: a single client, the same JSON-lines schema, and run-id plus restart information in `engine_start` (also closes ADV-0018 and ADV-0044 (2)).

## Consequences

- **API:** the auth flow is a breaking change for clients, documented in `rest-api.md`. Data fields and paths are unchanged, and `rest-api.md` versions only by fields, so the API stays `silentsnake.api/1`. **Open for Ronin:** bump to `/2` because the auth scheme changed?
- **Tests:** `smoke-api.sh` must:
  - start two processes;
  - assert the API's `/proc/<pid>/status` shows Cap* all zero and no group 0;
  - assert `[::1]:8765` is held by the API and refuses requests;
  - prove an impostor never receives a client proof.
- **Docs:** `docs/controls.md` gains IA-3 and SC-23 (mutual auth) and AC-6(10) (the API refuses privileges).
