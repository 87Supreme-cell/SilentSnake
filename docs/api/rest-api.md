# Local REST API: `silentsnake.api/1`

`silentsnake-api` (Go, standard library only) runs the capture engine as a child process, aggregates its [capture events](capture-events.md), and serves them to the dashboard. The dashboard is its only intended client.

## Security model
- **Listens on `127.0.0.1:8765` only.** `--listen` accepts no other host.
  - **Per-request checks:**
    - the peer must be IPv4 loopback;
    - `Host` must be exactly `127.0.0.1:8765`, which defends against DNS rebinding;
    - absolute-form request targets are refused.
  - **Clients** must use the literal `127.0.0.1`, never `localhost`.
  - **IPv6 loopback.** The API also holds `[::1]:8765` and closes every connection there, so another user can't squat it. If that port is already taken, the API refuses to start (ADV-0034).
- **Mutual authentication (ADR-0003).** The token at `$XDG_DATA_HOME/silentsnake/config/api-token` (default `~/.local/share/...`) is a pre-shared HMAC key and never crosses the socket.
  - **Token file:** 32 random bytes in hex, mode 0600, in 0700 directories. The API refuses to start if any of these is looser, is a symlink, or isn't owned by the user. The base directory must not be writable by others either.
  - **Handshake:** the server proves it knows the key before the client reveals anything (see [Authentication](#authentication)).
  - **Sessions:** every data endpoint takes `Authorization: Bearer <session>`. The long-term token is **not** accepted as a bearer.
- **Read-only.** Only `GET` is accepted, and nothing in the API changes capture, permissions or config.
- **Strict input.** Only documented query parameters are accepted, each once and non-empty. `limit` is an integer from 1 to 500. Anything else is `400` with a JSON error.
- **Rate limits and connection limits (ADV-0036, ADV-0037).**
  - **Separate budgets.** Handshake requests and every request without a valid session share a pre-authentication budget: 10/s, burst 20. Requests with a valid session have their own budget: 20/s, burst 40. Unauthenticated traffic can delay a new login but never starves an existing session.
  - **Connections:** at most 128 concurrent connections. Every rejection closes its connection.
  - **Streams:** at most 4 concurrent streams. A stream that can't be written within 10 s is closed (ADV-0041).
- **No privileges (ADV-0035).** The API refuses to start if any uid or gid is 0, if it has group 0, or if it holds any capability in the inheritable, permitted, effective or ambient set. It disables core dumps and marks itself non-dumpable before reading the token (ADV-0043).
- **Who holds `CAP_NET_RAW`.** Only the capture binary, granted once by the admin with `sudo setcap cap_net_raw=ep` (`release/install.sh`). The API must therefore not run under `NoNewPrivileges`, which would void that file capability.

## Running
```sh
silentsnake-api [--capture-bin ~/.local/bin/silentsnake-capture] [--interface any] [--listen 127.0.0.1:8765]
```
**Engine binary check.** Before every start, the capture binary and its directory must be owned by root or the user and not writable by group or others. The child gets a minimal environment.

**Restarts.** If the engine exits, or prints nothing for 5 s (it reports every second), the API kills it and restarts it with backoff: 1 s, doubling, max 60 s.

**What `/v1/overview` shows** (ADV-0038, ADV-0039):
- `engine.running: false`, `engine.last_error` and a risk reason;
- after a restart, `engine.restarts`, `engine.last_failure` and `engine.last_failure_at`, plus a reason for 10 minutes;
- `engine.last_event_at`.

**Restart history:**
- Connections open at a restart are closed with `end_reason: engine_restart`; they are not erased.
- Each flow carries `run`, because `flow_id` restarts at 1 in each engine run.

**Overlong lines.** An output line over 1 MiB is counted in `engine.events_rejected` and skipped.

## Authentication

`key` is the token file's 64 hex characters as ASCII bytes. `HMAC` is HMAC-SHA256, and `‖` is concatenation. Nonces are 32 random bytes, sent as 64 lowercase hex characters.

1. **Challenge.** `GET /v1/auth/challenge?client_nonce=<cn>` → `{"server_nonce": <sn>, "server_proof": HMAC(key, "silentsnake.api/1 server" ‖ 0x00 ‖ cn ‖ sn), "expires_in_s": 30}`.
2. **Verify the server.** The client checks `server_proof` in constant time. **If it doesn't match, the client stops and sends nothing more:** the peer is not the SilentSnake API. The dashboard shows a security alert.
3. **Session.** `GET /v1/auth/session` with `Authorization: SilentSnake-HMAC nonce=<sn>, proof=<HMAC(key, "silentsnake.api/1 client" ‖ 0x00 ‖ sn ‖ cn)>` → `{"session": <64 hex>, "idle_ttl_s": 600}`.

**Limits:**
- Server nonces are single-use (any attempt consumes them) and expire after 30 s. At most 64 can be pending.
- Sessions live in server memory only, expire after 10 idle minutes, and are capped at 16 (the oldest is evicted).
- On `401`, a client runs the handshake again.

Test vectors (`key` = `"ab"` × 32, `cn` = `0x0a` × 32, `sn` = `0x0b` × 32):

| Proof | Value |
|---|---|
| `server_proof` | `a3ca320fa2744e803db1bb6e7d80a5a733333c73853a3feead6c2f0e1cef36c7` |
| client `proof` | `e0d8c806900132dcd48dd4a602f93fb2cf63f4a5e6e14b7160823c9943cea69e` |

## Endpoints

| Endpoint | Returns |
|---|---|
| `GET /v1/auth/challenge`, `GET /v1/auth/session` | The handshake (see [Authentication](#authentication)). They need no session. |
| `GET /v1/health` | `{"status":"ok","api":"silentsnake.api/1"}` |
| `GET /v1/overview` | `risk` {`score` 0–100, `level`, `color`, `reasons[]`}, `engine` {`running`, `interface`, `version`, `started_at`, `packets_seen`, `bytes_seen`, `flows_active`, `kernel_dropped`, `incomplete`, `last_error`, `events_rejected`, `last_event_at`, `restarts`, `last_failure`, `last_failure_at`}, `active_flows`, `flagged_flows` (flagged flows that are open or ended within the last 5 minutes), `traffic_per_minute` [{`minute`, `bytes`, `flows`}] (last 60), `top_destinations` [{`name`, `bytes`, `flows`}] (top 10), `generated_at` |
| `GET /v1/connections?state=active\|recent\|all&limit=N` | `connections`: active flows newest first, then ended ones. Ended flagged flows from the last 5 minutes come first, even if harmless traffic has pushed them out of the last-500 list; then the rest, newest first. Each has the flow fields from the capture schema plus `run`, `started`, `last_seen`, `ended`, `end_reason` (including `engine_restart`), `initiator_bytes`, `responder_bytes`, `tls_anomalies`, `risk`, `risk_reasons`, `status` (`allowed` or `flagged`; stage A observes and never blocks), `summary` |
| `GET /v1/events?limit=N` | `events`: the last N capture events {`seq`, `ts`, `type`, `summary`, `flow_id`} for the live log |
| `GET /v1/stream` | Server-Sent Events: `event: log` (one per capture event) and `event: overview` (every second, plus `stream_dropped`: events this slow client missed) |

## Risk score v0

The score is a transparent heuristic over what stage A can see. It is a prompt to look, **not a verdict**. Every point comes with a reason in plain English. Per flow:

| Rule | Points |
|---|---|
| Inbound TCP/UDP connection from a routable peer (another machine opened it; ICMP and link-local/multicast peers such as IPv6 neighbour discovery don't count) | +25 |
| Transit traffic (neither end is this machine) | +10 |
| Unencrypted TCP service to a non-local peer: FTP 21, Telnet 23, HTTP 80, POP3 110, IMAP 143, LDAP 389 | +20 |
| Outbound TCP to a port ≥ 1024 with no known service | +10 |
| Each TLS ClientHello anomaly reported by the engine | +30 |

A flow scoring 50 or more is `flagged`. The overall score is the riskiest flow that is still open, whatever its age, or that ended in the last 5 minutes (ADV-0038). An engine restart is shown as a reason; it adds no points. On top of that, two engine signals from the last 10 minutes add points: UDP trailing-byte evasion (+40) and capture drops making the record incomplete (+15). The total is capped at 100. Levels: 0–24 `low` (green), 25–49 `guarded` (yellow), 50–74 `elevated` (orange), 75–100 `high` (red). A colour always travels with its label and number.

Process and systemd-unit attribution (stage C) will add per-process rules. The rule table is Ronin's to change.

## Versioning
Fields may be added within `/1`. Renaming or removing a field, or changing its meaning, bumps the version to `/2`. Clients must ignore unknown fields.
