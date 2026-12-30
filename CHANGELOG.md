# Changelog

All notable changes to **OpenTally Bridge** (`opentally-bridge`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.4] - 2026-12-31

### Fixed

- **Zero Pre-Grace TDL Call on Boot (`internal/tally/client.go`, `internal/tally/gate.go`):** Routed `Client.Ping()` through `TallyGate.DoDirectProbe()` so half-open circuit recovery after an offline Tally period uses a lightweight HTTP `GET /` check directly instead of firing `$$CurrentSimpleCompany` TDL XML before `BootGraceSeconds` elapses, while retaining `$$CurrentSimpleCompany` as the half-open recovery probe for normal `SendXML` calls.
- **XML-Escaped AlterID Filter Parsing in Mock Tally (`internal/tally/mocktally/mocktally.go`):** Unescaped XML entities (`&gt;`, `&lt;`) in `parseAlterBounds()` before parsing `$AlterId > ` / `$AlterId <= ` so incremental delta queries built by `envelopes.VouchersBounded` and master envelopes filter strictly by `AlterID`.

## [1.0.3] - 2026-12-30

### Added

- **Dual-Tally Option B (Multi-Port Simultaneous Sync):** Added `tally_instances` multi-port configuration (`EffectiveTallyInstances()` backward-compatible with legacy `tally_host`/`tally_port`), `excluded_companies` local per-company sync toggle, idempotent SQLite `company_states` migration for `source_port` and `source_label`, cloud register/heartbeat source-port metadata, graceful partial-availability polling when one Tally instance is closed while another is open, strict port-isolated outbox/reconcile/backup routing, and Local UI Dual-Tally management with a 1-click `+ Add Second Tally (Port 9001 — Kaccha)` preset and 2-line F1 setup guide.
- **Windows Single-Instance Lock:** Added Win32 `CreateMutexW("Local\\OpenTallyBridgeSingleton")` enforcement in daemon/tray mode so accidental duplicate launches open `http://127.0.0.1:<local_ui_port>` in the default browser and exit `0` cleanly instead of double-polling Tally.
- **1-Click Pause Sync (1 Hour) / Resume Sync Now:** Added `PauseFor`, `ResumeSync`, and `PausedUntil` wired to both the Windows system tray menu and Local UI (`POST /api/pause`, `POST /api/resume`) so busy billing hours can suspend Tally polling with zero XML traffic.
- **15-Second Tally Boot Grace & Session-Cached `StartupProbe`:** Added `boot_grace_seconds` (default `15s`) on `offline -> online` transitions so TallyPrime / Tally.ERP 9 spawns and loads companies at 100% native speed, plus 15-minute per-port `StartupProbe` caching invalidated automatically on transport error.

### Changed

- **Zero-Lag Tally Transport & 94% Lighter Idle Polling:** Reused a single persistent `tally.Client` + `TallyGate` per `host:port` across `pollLoop`, Local UI, outbox, reconcile, and backup; enabled `DisableKeepAlives: true` on loopback HTTP transport so every short Tally XML socket closes immediately; updated gentle defaults (`PollIntervalSeconds=60`, `MinRequestSpacingMs=800`, `GentleBackfillPauseMs=1500`, `MaxChunkRows=200`, `DefaultFollowUpDelay=30s`); and added an idle fast-path in `SyncCompanyCycle` that skips redundant `RegisterCompany` and opening/closing `fetchExtent` calls when `AltMstId` and `AltVchId` have not changed.

## [1.0.2] - 2026-12-29

### Changed

- **Windows Defender / SmartScreen False-Positive Hardening:** Removed `-s -w` stripping from Windows release builds (`-H=windowsgui` only) so standard Go symbol/PCLNTAB metadata remains intact for AV ML classifiers, and embedded authentic PE resources (`RT_ICON` 16/32/48/256 emerald-and-slate shield icon, `RT_GROUP_ICON`, `VS_VERSIONINFO`, and `asInvoker` + `PerMonitorV2` + UTF-8 `RT_MANIFEST`) via a zero-dependency pure-Go COFF `.syso` generator (`cmd/genwinres`).
- **Windows Tray Icon & Shutdown Reliability:** Loaded the embedded application icon (`RT_GROUP_ICON` ID 1) in the Win32 system tray and fixed a startup/shutdown race in `internal/tray` when `Stop()` or context cancellation races with `CreateWindowExW` on Windows.
- **CI & Release Workflows:** Fixed Windows CI tests in `internal/tray/tray_test.go`, verified embedded PE resources and vendor-neutrality in CI, and replaced the unresolvable `azure/trusted-signing-action@v0.5.7` reference in `.github/workflows/release.yml` with PowerShell-based optional Azure Artifact Signing.

## [1.0.1] - 2026-12-29

### Added

- **Item Invoice, Ledger, Agst-Ref & Scheduled Backup Parity:** Added full stock-item invoice and bill-by-bill `Agst Ref` outbox support, server-triggered scheduled cloud backup execution with retry cooldowns, and release workflow improvements.

## [1.0.0] - 2026-12-29

### Added

- **Production Tally XML Transport (`internal/tally/`):** Single-flight `TallyGate` priority bulkhead (`WRITE > LIGHT_READ > HEAVY_READ`), 500 ms minimum inter-request pacing, asymmetric retry policy, 3-failure/10 s circuit breaker with `$$CurrentSimpleCompany` half-open recovery probe, explicit IPv4 `tcp4` dialing, port-9000 collision detection, UTF-16LE BOM encoding, bounded streaming UTF-16/UTF-8 decoding, `&#4;` XML 1.0 sanitizer, strict 8-digit `TallyDate` validation, and automatic TallyPrime 3.0+ vs Tally.ERP 9 schema adaptation.
- **2-Level `AlterID` Sync & 3-Tier Reconciliation (`internal/syncer/`):** Sparse-gap-free date-aggregated voucher pagination, paired-extent delta vs snapshot verification, atomic post-ACK SQLite (`modernc.org/sqlite`) cursor commits, `Alt+D` hard-delete tombstone sweeps, Automatic `_vchnumber` shift reconciliation, closing-balance drift detection, backup-rollback & FY-split detection, and 13 authoritative Financial/Inventory report snapshots.
- **10-Layer Anti-Corruption Safe Outbox (`internal/outbox/`):** Zero-TDL `Import Data` builders for all 14 accounting/inventory voucher types, Party Ledgers, Stock Items, and full-body `ACTION="Cancel"` (`ACTION="Delete"` permanently disabled), Optional/Draft posting mode, closed-period `min_writable_date` locks, series-level `VOUCHERNUMBERSERIES.*` `Auto Renumber` preflight, integer-paise zero-sum & GSTIN/GST validation, crash-safe `POSTING -> VERIFYING` SQLite leases, strict 7-counter `ImportResult` parsing, and mandatory read-back verification.
- **Zero-Torn Encrypted Cloud Tally Backups (`internal/backup/`):** 4-tier company folder auto-discovery with mandatory sanity guards (`Company.{900,1800}` & `TranMgr.{900,1800}` > 1024 B, `<=500` files, `<=4 GiB`), pure-Go Windows VSS COM snapshots (Mode A) and zero-UAC quiescent pre/post verification (Mode B), Deflate-level-6 ZIP + SHA-256 `manifest.json` wrapped in 64 KiB framed AES-256-GCM `.otbak` (Argon2id `t=3, m=65536, p=2`), 25-character Crockford Base32 Recovery Keys (`OTBK-...`), printable Emergency Recovery Card HTML, resumable 8 MiB chunked uploader (`presigned_multipart` with S3/R2 signed-header compliance + `relay`), and 1-click Side-by-Side Restore into non-colliding `900001\`, `900002\`, ... company folders.
- **Pure-Go Win32 Tray, Power Wake, SCM Service & Guarded Local UI (`internal/tray/`, `internal/localui/`):** Pure-Go `Shell_NotifyIconW` system tray + `WM_POWERBROADCAST` resume wake hook, optional `--service` Windows SCM mode, and embedded local console on `http://127.0.0.1:19450` protected by strict `Host`/`Origin` DNS-rebinding guards (`403`) and per-launch CSRF nonces.
- **OpenTally Wire Protocol v1.1 Client (`internal/cloud/`):** Full 16-endpoint outbound HTTPS client with canonical HMAC-SHA256 signing, fresh nonce/timestamp per retry, gzip JSON ingest, raw binary chunk `PUT` signing `X-Chunk-Sha256`, and zero-downtime automatic credential rotation.
- **Standalone Local Mock Tally Server CLI (`cmd/mocktally-server/`):** Turnkey local HTTP server exposing `internal/tally/mocktally` with `--addr`, `--mode prime|erp9`, `--company`, `--encoding`, `--educational`, and `--data-dir` synthetic `Company.900`/`TranMgr.900` seeding for zero-Windows development and encrypted backup testing.
- **Release Engineering & CI/CD:** `Makefile`, `.gitignore`, per-user zero-UAC Inno Setup 6 script (`installer/opentally-bridge.iss`), GitHub Actions CI (`.github/workflows/ci.yml`), and tagged Windows Release workflow with optional Azure Trusted Signing / SignPath.io code signing and `SHA256SUMS.txt` (`.github/workflows/release.yml`).
