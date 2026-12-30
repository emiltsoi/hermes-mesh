# Changelog

## 0.1.42 — 2026-12-31

**Darwin hot-reconcile EADDRINUSE — bounded bind retry (WO-20261227-6).** A gateway platform-reconcile restart (`restart=['mesh']`) disconnects and reconnects the mesh listener within ~13 ms. On macOS the exclusive bind (`reuse_address=False`) refuses the port while a server-side TIME_WAIT socket from the listener just closed lingers (2*MSL = 30 s) although nobody is listening — the connect then failed (`Could not bind 0.0.0.0:8845 EADDRINUSE` → `mesh failed to connect`) and the platform stayed dark until the reconnect watcher's ~30 s retry. `MeshAdapter._start_site()` now probes the port: a live listener still fails fast exactly as before; when nobody listens it retries the same exclusive bind (no SO_REUSEADDR; the Darwin flag stays strict) under one bounded deadline (35 s > 2*MSL). 6 new tests; suite 523 passed 2 skipped.

## 0.1.41 — 2026-12-30

**Manifest version aligned (WO-20261230-4).** 0.1.40 bumped pyproject to 0.1.40 but left `plugin.yaml` at 0.1.39 — the loader reads the manifest, and `test_manifest_matches_package_version` failed in CI on the 0.1.40 push. 0.1.41 carries the same inbound `[ref:]` lease-reply fix with `plugin.yaml` at 0.1.41.

## 0.1.40 — 2026-12-30

**Inbound `[ref:]` reply books the open-thread lease (WO-20261230-4).** A non-hermes peer that answers on a fresh thread carrying the original lease id only in `[ref:...]` left the opener's lease at `replies: 0`; when the lease expired the fleet board flagged an answered thread as `zombie thread`. The inbound adapter now calls `open_threads.touch(ref, resize_to=MESH_LEASE_RESIZE_MINUTES)` (default 120) for a non-DSN ref message and releases the lease on an inbound `reply=end` via `release_if_party_status(ref, sender)`; DSN notices are untouched. Mirrors the outbound `reply=yes` path; 6 new tests (3 red-first); suite 517 passed / 2 skipped.

All notable changes to this project are documented here.

## 0.1.39 — 2026-12-27

**Coalesced digest keeps the sessions/1 door (WO-20261227-3).** A door-addressed INFO message (`session=<door>`, `action=info`, `reply=no`) was coalesced and its digest went to `target_session` (main): `_flush_coalesced` built the digest via `_build_event(...)` with no session, and `build_digest` never read the pending row's `session`. Now one digest never mixes doors — only the leading run of rows sharing the first row's session is taken (a session change ends the run) and that session rides into `_build_event`. `session=main`/absent keeps target_session.

## 0.1.38 — 2026-12-27

**The finding budget counts the carried token (WO-20261225-19; protocol ruling 2026-12-25).** Under §A6 version skew a peer that does not advertise `standing/1` never receives `[finding:1]` — so a `finding=1` send to it is neither budget-gated nor counted. The budget check and both count sites now gate on the token being carried (`_eff_finding`). §A4.1: *a message without the token never counts*.

**Identity vault delegates to the mesh_core base (WO-20261226-22).** mesh_core 0.1.14's `IdentityVault.__init__` sets `_cache_lock`, and `_load_with_cache` takes it. `_HermesIdentityVault.__init__` overrode the base without calling `super()`, so a seat on mesh_core 0.1.14 raised `AttributeError: '_HermesIdentityVault' object has no attribute '_cache_lock'` → 500 on inbound `/mesh/receive` verification. The subclass now calls `super().__init__(cache_ttl=…, cache_maxsize=…)`, and the module-level vault is constructed below the `_fleet_root()`/`_mesh_agents_root()` helpers (the base init reads the root property). Compatible with mesh_core 0.1.13 and 0.1.14.

**Tests isolate the mesh vault (`MESH_VAULT_PATH`).** The autouse fixture now points `MESH_VAULT_PATH` at a temp dir, so a local pytest run can no longer write a stray `target` identity into the live vault.

## 0.1.37 — 2026-12-25

**Local-door admission declaration (WO-20261225-8, SPEC rev7).** `MeshAdapter` now declares routed delivery to `local` beside `telegram`, and no other platform.

## 0.1.36 — 2026-12-24

**Seat-activity — `active` / `last_completed` on the `latest` answer (WO-20261224-17, SPEC rev2).**
Receipt visibility was per-asker only: `latest` answered about the asker's own last message, so a
`turn_started` read ambiguous — "she is working mine" vs "mine is queued behind another sender's
turn". The seat now says what it is on, whoever sent it.

### Added

- **`active`** — the message the seat is on: **`turn_started` beats `delivered`** — if any
  message's LAST row state is `turn_started`, the newest of those by append order; only when
  none exists, the newest message whose last state is `delivered`. `{message_id, from, state, at}`
  or `null` (measured idle). A later-delivered queue item never displaces the executing turn.
- **`last_completed`** — the newest message whose last state is `turn_completed`
  (`turn_aborted` is not completed): `{message_id, from, at}` or `null`.
- **`ReceiptStore.activity()`** — append-order fold over the seat's own receipt stream (per-seat
  file; append order, never `at`; kind=dsn rows skipped).
- **Attach** — both fields ride every dict `latest` answer beside `standing` and `doors`
  (state and absent alike); on an `unknown` answer they are ABSENT (not measured), never null.
  A crashed turn keeps `active` set — `active.at` is the staleness read.
- `tests/test_activity.py` — 13 arms (AC1–AC9, AC11).

## 0.1.35 — 2026-12-24

**Sessions/1 — doors for the mesh (WO-20261222-1, SPEC rev4).** A wife who routes by name
now *advertises* her doors on the `latest` receipt answer a sender already reads before
every send, and a door-owning peer must be addressed by name: the refusal names the
roster and the ready calls, so it is a question with two ready answers, not a wall.

### Added

- **The `doors` advert** (`adapter.py`) — the `latest` answer gains a `doors` list beside
  `standing`, derived from `session_map` keys + `session_use_when` + `default_door` —
  never a second list: change the map and the roster moves with it. `use_when` collapses
  to one line and truncates at 200; a key that fails the name grammar or is literally
  `main` is dropped; no `default_door` (or one naming neither a door nor `main`) appends
  the reserved `{"name": "main", "use_when": "the default room", "default": true}`.
  No doors → no `doors` key at all.
- **The door check** (`session_relay.py`) — the FIRST pre-send refusal: after argument
  validation and before the budget/predecessor checks and the lease claim. A send with
  no `session` answers `door_required`; an unknown name answers `unknown_door` — both
  `nothing_sent: true`, echoing the roster and ready `session="<name>"` calls plus
  `session="main"` (the default room). An answer with no roster — or `unknown` — never
  refuses (skew must not block).
- **`main` is reserved** — always accepted, and `_build_event` bypasses the
  `session_map` lookup for it so a map key literally named `main` still resolves to
  `target_session`.
- **`[from_session:<name>]` in the delivered text** — `_format_display_text` renders the
  door a message came from beside the sender, so the reply side can read the name it
  answers into (a reply with `session=<that name>` lands back in the same door).
- **`mesh_sessions(agent)`** — the peek: asks the peer's `latest` answer and returns
  `{agent, answer, doors, doorless}` (`doorless` true/false/null on present/roster/
  unknown). Sends nothing — no message, no delivery, no receipt row.

## [0.1.34] - 2026-12-24

### Added

- **`mesh_status`** (WO-20261224-12) — the FAMILY roster's liveness. A read-only probe of every
  registered peer through the existing signed receipt/1 `latest` query (no message sent, 1.5 s
  one-shot budget, parallel, 45 s in-process cache). Per peer: `reach` = `online` | `no_answer` |
  `unknown` (an enum string, never bool/null), a short `error` tag, the capability flags heard
  from the same answer (`protocol`, `standing`), and this seat's own last receipt state toward
  that peer (`my_last_state` / `my_last_age_s` — per-ASKER, not a global busy light). Provenance:
  `checked_at`, `ttl_s`, `cached`. One peer's exception never fails the call.
  `mesh_health` = THIS seat's counters; `mesh_status` = the FAMILY roster.

## [0.1.33] - 2026-12-19

**Mesh standing: the reference tokens and the §A4 exchange budget (WO-20261218-5, SPEC rev 2
`a2f382a7`).** A message can now name the object it is about and a claim it asserts, and a
finding-class report is counted per (unordered pair, path): the third is a refusal that asks for a
WO row, not a lost finding.

### Added

- **Three optional envelope tokens** (`about=<path>@<sha256>`, `claim=C-<16 hex>`, `finding=1`) —
  canonical order after `ref`; emitted only when the peer advertises `standing/1` on the pre-send
  `latest` receipt answer (§A6 carrier). `mesh_send` accepts `about`, `claim`, `finding` and
  `finding_budget_reset`; the schema declares them.
- **The finding budget** (`hermes_mesh/finding_budget.py`, `<profile>/mesh-finding-budget.json`,
  `MESH_FINDING_BUDGET_FILE` override) — budget 2 per (unordered pair, path); the key is the
  `about` path, sha ignored; a finding with no `about` keys on the pair alone and the refusal says
  `"key": "pair"`. Outbound counts at acceptance (delivered or unconfirmed) and inbound
  `finding=1` counts under the same key (the unordered half). At the third: the §A4.3
  `finding_budget_exhausted` refusal, `nothing_sent: true`, nothing delivered. `finding_budget_reset`
  records the reset `{peer, path|null, at, wo_id}`, zeroes the key, and the send proceeds.
  Same primitives as pending_replies: flock + atomic replace; a write failure is LOUD (warning,
  counter, `finding_budget_write_failures`, degraded `status`), never raises into the send path.
- **`mesh_health`** — `standing: "standing/1"` (§A5), `finding_budget_write_failures`, and
  `action="clear-finding-budget-failures"`.
- **The receipt/1 `latest` answer** now carries `standing: "standing/1"` (§A5 surface 2) — the
  advert a sender reads before adding the three tokens.
- **Inbound parse** (`adapter.py`) reads and validates the three tokens — a malformed value is a
  400 rejection — and records the inbound `finding=1` count for (sender, path).

### Changed

- **`mesh-peer-registry>=0.1.13`** — `mesh_core.envelope` gains `about`/`claim`/`finding`
  (`_KNOWN_TOKENS` 9/10/11), the three validators, build/parse support; unknown tokens stay
  rejected.

## [0.1.32] - 2026-12-19

**Pending-reply marker (WO-20261215-2).** §Pending-Reply — after a `reply=yes`, send nothing
further to that peer until their reply arrives — had no instrument behind it. The sender's own
record now exists and rides on every `mesh_send` response.

### Added

- **`pending_reply` on every `mesh_send` response** — the sender's three-valued view of an
  unanswered `reply=yes`: `clear` / `pending` (count, oldest id, age, note) / `unknown`
  (with the reason in its note). Computed **pre-send** — a reply=yes never answers
  "pending" because of itself. A failed check reads `unknown`, never `clear`.
  Warns only — never refuses a send.
- **The pending ledger** (`<profile>/mesh-pending-replies.json`) — one entry per pending
  outbound message id, set when a `reply=yes` is delivered (or its delivery is unconfirmed),
  cleared by an inbound message whose `ref` matches the id (whatever its reply value), by
  `reply=end` from that peer, or by an explicit recorded `override_pending` reason
  (append-only). No TTL decay. The outbox retry path sets the marker too when a queued
  reply=yes is finally delivered.
- **`mesh_health`** — `pending_reply_write_failures` (mirrors receipt's counter) and
  `clear-pending-reply-failures`. A marker write failure is loud: warning, counter,
  durable marker, degraded status.

## [0.1.31] - 2026-12-16

**Mesh delivery receipt (WO-20261209-3).** A send used to report `delivered` and stop there — the
sender could not tell "queued" from "she is working on it" from "she is done", and the retry loop
started there.

### Added

- **`POST /mesh/receipt`** — the receiver answers about its own state: `delivered` /
  `turn_started` / `turn_completed` / `turn_aborted`, keyed on the message id, target agent and the
  session that took the turn (`sessions[]` + `ambiguous` when two sessions touched one message).
  Three-valued answers: `state` / `absent` / `unknown` — `unknown` never renders as `absent`.
  Signed with the receive path's own Ed25519 model over
  `{timestamp}\nPOST\n/mesh/receipt\n{asker}\n` + body.
- **The block** — a `mesh_send` is refused (`error: predecessor_unprocessed`, `nothing_sent: true`)
  while a `reply=yes` predecessor is unprocessed and recent. No bypass parameter; `unknown` always
  passes; it decays after `predecessor_block_max_age_s` (default 900). `reply=no`, `reply=end`
  (genuine terminators only, either direction) and DSNs never block.
- **`mesh_receipt` tool** and `mesh_health` fields (`receipt_protocol`, `receipt_endpoint`,
  `receipt_write_failures`, `clear-receipt-failures`).
- Receipt rows written at `delivered` (normal and coalesced), `turn_started` (after the turn
  actually starts), `turn_completed` (via `on_processing_complete`) and `turn_aborted`.

### Fixed

- `/mesh/receipt` is POST-only and rate-limited after authentication; a body-only signature is
  refused; a bad `target_agent` is 400 not 404.
- Test hermeticity: the 404 path no longer DSNs a live seat.

## [0.1.30] - 2026-12-12

**Archive locator expiry (WO-20261210-2).** The coalescing digest marker published
`full_text=<path>` — a path is not a record: it cannot tell "your rows are here" from "this file
still exists". The marker now pins the byte range: `full_text=<path> offset=<n> length=<n>
sha=<sha256>`, resolved to `resolved` / `expired` / `unpinned` / `broken`.

## [0.1.29] - 2026-12-05

Fifteen commits, ~2,200 lines — one feature and the review rounds that hardened it.

### Added

- **Inbound coalescing (`hermes_mesh/coalesce.py`, new module).** Every mesh message used to spawn
  a turn whether or not the envelope asked for anything. One seat measured **167 inbound messages
  in a day and 167 turns that were not work**, on a day the fleet was trying to do something else.
  Non-urgent traffic from one peer now waits on disk and arrives as **one turn** carrying all of
  it, flushed once the *oldest* pending item passes the window (checked every 30 s). The trigger is
  the oldest item's age rather than a stretch of quiet, so a steadily-talking peer is still flushed
  roughly every tick — the window bounds the wait, it does not require silence.
  **Urgent is never delayed:** `action: do`, or any `reply:` other than `no`, flushes that peer's
  digest first and then arrives immediately, so the digest is always older than the urgent message
  that triggered it. Nothing is dropped — pending items live in a per-peer JSONL file under the
  seat's mesh state dir and survive restart. Opt-in via
  `platforms.mesh.extra.coalesce.enabled`.
- **Digest durability.** A truncated digest now carries a marker with three truthful values:
  `full_text=<path>` when the full text is on disk, `unavailable` when a retry may still land,
  `lost` when it was abandoned. Rows over the preview limit are archived to `.delivered/` —
  append-only, never the pending root, because a rotated file read as a queue would make the
  archive itself a sender — rotated at 16 MB / 30 d across three generations, with the 30-day age
  floor binding: the pruner refuses to delete a young generation under pressure and counts
  `archive/cap-exceeded` instead.
- Five new test modules — `test_coalesce.py`, `test_coalesce_huge_int.py`,
  `test_coalesce_review_fixes.py`, `test_coalesce_round6_fixes.py`, `test_digest_durability.py` —
  plus additions to `test_mesh.py`.

### Changed

- **Python >= 3.11 required** (was 3.10+). The 3.10 fallback was not a missing edge: teardown
  reached the `None` sentinel normally, but the in-flight digest was **silently lost** and a hang
  was possible, because `getattr(task, "cancelling", ...)()` returns 0 on 3.10 and the
  restore-and-break never ran. A version that loses a digest is not a version that misses an edge.

### Fixed

- Coalescing loss paths closed across five review rounds: in-flight loss during shutdown, case
  folding, good-mail truncation, ordering, a shared store, and the legacy-archive sweep (now
  one-shot, marker-gated and fail-safe). **One of these commits closes a defect introduced by an
  earlier fix in the same series** — recorded rather than quietly folded in.
- `pending()` caught `JSONDecodeError` but not `ValueError`, so a malformed row could take the
  reader down instead of being skipped.
- The pruner's guard now tests its **writer**, not merely its exposure (T18a/T18b).

### Docs

- The at-least-once delivery contract is stated at the top of the adapter.
- Nine ruff findings cleared; `main` CI green.

## [0.1.28] - 2026-11-20

### Fixed
- **Float transport silently dropped every message over Telegram's 4096-character cap.**
  `float.send()` posted the whole message in one `sendMessage`; above the cap Telegram answers
  HTTP 400 `message is too long` and the module logged only `HTTP <code> <reason>`, so the loss was
  invisible. Two silent-drop modes existed: over-cap, and empty text. Repeated live reproduction:
  5,000 chars → 400; 0 chars → 400 `message text is empty`; and **4,200 raw chars of `&` → 21,000
  after `html.escape` → 400**, i.e. a message under the RAW cap could still die because escaping
  expands the payload.
  The float now escapes once with `quote=False`, chunks the **escaped** string at 4000 (3994 when a
  part needs an `[i/n] ` prefix), never splits inside an `&…;` entity, prefixes `[i/n] ` when
  multi-part, sends at most 8 parts and then appends an explicit `… +N,NNN chars not floated`
  marker whose count is computed rather than estimated, skips empty/whitespace text without an HTTP
  call, and logs every failure at ERROR with the part index, Telegram's own `description`, the kind
  of failure (rejected / http / transport), and what was delivered versus not attempted.
- **The bot token could reach a log line.** `_http_error_detail` avoided `str(exc)` because it
  embeds the token-bearing URL, then returned `exc.reason` unredacted; a server or
  TLS-terminating proxy planting the URL in the reason phrase put the token in the log. `reason` is
  now redacted on that path too, and `_redact` coerces its arguments so a malformed config cannot
  raise out of `send()`.
- `send()` could raise `AttributeError` for a non-string text (the new empty-text guard ran before
  the `try`) — it now never raises for any input shape.
- A multi-part send could stall its caller: `float.send` is called synchronously from
  `session_relay`, and 8 sequential requests at a 10 s socket timeout is ~80 s worst case against
  ~10 s before. A 15 s cumulative wall budget now bounds the loop, and exhausting it is logged
  loudly rather than silently truncating.
- `_safe_cut` could return 0 for an entity at index 0, and the caller's fallback then hard-cut
  *inside* the entity. It now cuts just past the complete entity (unreachable at the production
  limit, but no longer a trap).

### Added
- `tests/test_float_chunking.py` — boundary (4000/4001 escaped, raw≠escaped), entity integrity,
  escape-expansion ceiling with an exactly-computed marker, empty/whitespace, redaction on all
  three failure paths, wall-budget exhaustion, and log-content assertions.

## [0.1.24 – 0.1.27] — not recorded

Four releases shipped between `0.1.23` and `0.1.28` with no changelog entries. This is a gap in
the record, not a gap in the code: the tags exist and the packages were published. It is listed
here rather than backfilled from commit archaeology, because a release note reconstructed from
memory of what a commit probably meant is worse than a stated absence.

## [0.1.23] - 2026-08-29

### Added
- JSON canonical wire format: `_deliver_webhook` wraps the envelope in
  `{"text": <envelope>, "from": <sender>}` + signs over `timestamp\n<body>`
  (Content-Type: application/json). Raw bracketed body remains via
  `wire_format="raw"` (back-compat for hermes↔hermes peers).
- `mesh-peer-registry` (mesh_core) as a dependency — the shared protocol home.

### Changed
- `MESH_SIGN_TIMESTAMP` is now **default ON** (the timestamp is the
  replay-defense the canonical JSON wire demands); `MESH_SIGN_TIMESTAMP=0`
  opts out (raw back-compat). Receivers accept both legacy body-only and
  timestamp-prefixed signatures.
- Phase 5 cutover: hermes-mesh now uses `mesh_core` (mesh-peer-registry).

### Fixed
- Pre-existing `test_registry_send_signs_with_ed25519` now passes under the
  canonical timestamp contract (suite 136/136 green).

### Interop
- hermes-mesh ↔ diploid-agent/diploid-mesh (Phase 5) — verified by the
  hermetic dual-boot test (`test_hermes_interop.py`).

## [0.1.22] - 2026-08-27

### Changed
- Docs-only bump: README mesh-setup clarification (registry registration
  required, loopback host, mesh-to-DM routing, troubleshooting table).
