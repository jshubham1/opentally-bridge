# OpenTally Bridge (`opentally-bridge`)

Open-source, clean-room **MIT** Windows connector for **TallyPrime** (1.x–7.x) and **Tally.ERP 9** built in pure Go (`Go 1.24+`, `CGO_ENABLED=0`).

`opentally-bridge` installs **zero `.tdl`/`.tcp` files inside Tally**, opens **zero inbound firewall ports**, and speaks exclusively to Tally's official XML-over-HTTP port (`127.0.0.1:9000`) and any cloud server implementing **OpenTally Wire Protocol v1.1** over outbound HTTPS.

## Key Capabilities

- **Production-Hardened Tally Transport (`internal/tally/`):** Single-flight `TallyGate` priority bulkhead (`WRITE > LIGHT_READ > HEAVY_READ`), 500 ms minimum inter-request pacing, asymmetric retries, 3-failure/10 s circuit breaker with `$$CurrentSimpleCompany` half-open probe, explicit IPv4 `tcp4` dialing, port-9000 collision checks, UTF-16LE BOM wire encoding, bounded streaming UTF-16/UTF-8 decoding, `&#4;` sanitizer, strict 8-digit `TallyDate` guard, and automatic TallyPrime 3.0+ vs Tally.ERP 9 schema adaptation.
- **2-Level `AlterID` Sync & 3-Tier Reconciliation (`internal/syncer/`):** Sparse-gap-free date-aggregated voucher batching, paired-extent delta vs snapshot verification, atomic post-ACK SQLite (`modernc.org/sqlite`) cursor commits, `Alt+D` + Automatic `_vchnumber` shift reconciliation, closing-balance drift detection, backup-rollback / FY-split detection, and 13 authoritative Financial/Inventory report snapshots.
- **10-Layer Anti-Corruption Safe Bi-Directional Writes (`internal/outbox/`):** Zero-TDL `Import Data` builders for all 14 accounting/inventory voucher types + Party Ledger + Stock Item + full-body `ACTION="Cancel"` (`ACTION="Delete"` permanently disabled), Optional/Draft mode (`ISOPTIONAL="Yes"`), closed-period `min_writable_date` locks, series-level `VOUCHERNUMBERSERIES.*` `Auto Renumber` preflight, integer-paise zero-sum & GST validation, `POSTING -> VERIFYING` crash recovery, strict 7-counter parse, and mandatory read-back verification.
- **Zero-Torn Encrypted Cloud Tally Backups (`internal/backup/`):**
  - 4-tier company data folder discovery (override -> live Tally XML -> `tally.ini`/`UserTally.ini` -> Windows defaults) with mandatory sanity guard (`Company.{900,1800}` > 1024 B, `TranMgr.{900,1800}` > 1024 B, `<=500` files, `<=4 GiB`).
  - Dual-mode zero-torn snapshots: pure-Go Windows VSS COM (`vssapi.dll` + `ole32.dll`, `CGO_ENABLED=0`) in elevated/`--service` mode, OR Mode B zero-UAC quiescent pre/post verification (`TallyGate.PauseWrites`, `<5s` `.tsf`/`.lck` quiet check, `PreManifest`/`PostManifest` + `opening_extent == closing_extent`, deleting staging and retrying on ANY mutation).
  - Standard Deflate-level-6 ZIP + per-file SHA-256 `manifest.json` wrapped in **64 KiB framed AES-256-GCM `.otbak`** (Argon2id `t=3, m=65536, p=2`, header-hash + frame-index + `is_final` AAD binding), 25-char Crockford Base32 Recovery Key (`OTBK-XXXX-XXXX-XXXX-XXXX-XXXX`), 16-char non-secret `key_fingerprint`, printable Emergency Recovery Card HTML, resumable 8 MiB chunked uploader (`presigned_multipart` + `relay`), and 1-click Side-by-Side Restore into non-colliding company folders (`900001\`, `900002\`, ...).
- **Pure-Go Win32 Tray, Power Wake & Guarded Local UI (`internal/tray/`, `internal/localui/`):** Pure-Go `Shell_NotifyIconW` tray + `WM_POWERBROADCAST` resume wake hook + optional Windows SCM `--service` mode, plus an embedded setup/power UI on `http://127.0.0.1:19450` protected by strict `Host`/`Origin` DNS-rebinding allowlists (`403`) and per-launch CSRF nonces.

## Quickstart: Local Mock Tally Live Demo (No Windows or Tally Required)

Any developer on macOS, Linux, or Windows can run `opentally-bridge` live against realistic TallyPrime 3.0+ or Tally.ERP 9 fixtures — including masters, vouchers, pending bills, P&L / Balance Sheet / Trial Balance reports, voucher write/cancel, and encrypted `.otbak` backup & side-by-side restore — using the bundled standalone `mocktally-server` CLI.

### 1. Start the Local Mock Tally Server (Terminal 1)

```bash
# TallyPrime 3.0+ (Release 7.1) mode with synthetic Company.900/TranMgr.900 backup data
go run ./cmd/mocktally-server \
  --addr 127.0.0.1:9000 \
  --mode prime \
  --company "Demo Hardware Pvt Ltd" \
  --data-dir ./.mocktally-data

# Or use the Makefile shortcut:
make mock-tally

# Optional: emulate Tally.ERP 9 (Release 6.6.3) or Educational Mode
go run ./cmd/mocktally-server --addr 127.0.0.1:9000 --mode erp9 --company "Demo Hardware Pvt Ltd"
go run ./cmd/mocktally-server --addr 127.0.0.1:9000 --mode prime --educational
```

### 2. Run `opentally-bridge` Against Mock Tally (Terminal 2)

```bash
# Verify Mock Tally responds on 127.0.0.1:9000
curl -s http://127.0.0.1:9000/

# Launch the bridge + Local Console at http://127.0.0.1:19450
go run ./cmd/opentally-bridge --cli --data-dir ./.dev-bridge-data

# Or run a full local encrypted backup & 1-click Side-by-Side Restore test (no cloud needed!)
go run ./cmd/opentally-bridge backup \
  --no-upload \
  --out ./demo-backup.otbak \
  --key "OTBK-7K4M-9P2Q-R8V3-X5W2-H6N9" \
  --data-dir ./.dev-bridge-data

go run ./cmd/opentally-bridge restore \
  --file ./demo-backup.otbak \
  --key "OTBK-7K4M-9P2Q-R8V3-X5W2-H6N9" \
  --dest ./.mocktally-data
# Extracts verified files into ./.mocktally-data/900001/ without overwriting 100001/!
```

### `mocktally-server` Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--addr` | `127.0.0.1:9000` | Local TCP listen address (`host:port`) |
| `--mode` | `prime` | Compatibility profile: `prime` (TallyPrime 3.0+ / Release 7.1) or `erp9` (Tally.ERP 9 Release 6.6.3) |
| `--company` | `Demo Hardware Pvt Ltd` | Active company display name |
| `--company-number` | `100001` | 6-digit Tally company folder number |
| `--company-guid` | `b710994d-3517-4bd2-b235-df5b84310556` | Company GUID |
| `--encoding` | `utf16le_bom` | Wire response encoding (`utf16le_bom`, `utf16be_bom`, `utf8_bom`, `bomless_utf16le`, `utf8_plain`) |
| `--educational` | `false` | Enforce Tally Educational Mode date restrictions (1st, 2nd, 31st only) |
| `--data-dir` | `""` | Optional root directory where synthetic `<dir>/<company-number>/{Company.900,TranMgr.900,Manager.900,LinkMgr.900}` files are seeded and exposed via Tally XML |
| `--quiet` | `false` | Suppress startup banner and per-request access logs |
| `--version` | `false` | Print version and exit |

## Installation (Windows)

### Option A: Per-User Installer (Recommended — Zero UAC Prompt)

Download `opentally-bridge-setup-<version>.exe` (or `opentally-bridge-setup.exe`) from GitHub Releases, or build it locally from [installer/opentally-bridge.iss](installer/opentally-bridge.iss). It installs cleanly under `%LOCALAPPDATA%\OpenTallyBridge\`, registers a per-user `HKCU\...\Run` startup entry, and opens the guarded local UI at `http://127.0.0.1:19450`.

### Option B: Portable Static Executable (`opentally-bridge.exe`)

Verify the SHA-256 digest against `SHA256SUMS.txt` before running:

```powershell
# PowerShell checksum verification
Get-FileHash .\opentally-bridge.exe -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```

### Option C: Windows Service Mode (Elevated Mode A VSS Backups)

```powershell
sc.exe create OpenTallyBridge binPath= "\"C:\Program Files\OpenTallyBridge\opentally-bridge.exe\" --service" start= auto
sc.exe start OpenTallyBridge
```

## CLI Usage

```bash
# Print version
opentally-bridge --version

# Pair this PC with an OpenTally cloud backend (one-time XXXX-XXXX code)
opentally-bridge pair --server https://your-server.example.com --code V7KM-4Q9P

# Run a single headless sync + outbox (+ optional backup/reports) cycle (ideal for CI/E2E)
opentally-bridge --cli --once --include-reports

# Trigger an encrypted zero-torn cloud backup for a company GUID
opentally-bridge backup --company b710994d-3517-4bd2-b235-df5b84310556

# 1-Click Side-by-Side Restore (extracts into non-colliding 900001\, verifying every file SHA-256)
opentally-bridge restore \
  --file backup.otbak \
  --key "OTBK-7K4M-9P2Q-R8V3-X5W2-H6N9" \
  --dest "C:\Users\Public\TallyPrime\Data"

# Run default tray + local UI daemon (127.0.0.1:19450)
opentally-bridge
```

## Makefile Targets

| Target | Description |
| --- | --- |
| `make vet` | Run `go vet ./...` static analysis across all packages |
| `make test` | Run full pure-Go test suite (`CGO_ENABLED=0 go test -count=1 ./...`) |
| `make test-race` | Run tests with the Go race detector (`go test -race -count=1 ./...`) |
| `make build-local` | Build native `dist/opentally-bridge` and `dist/mocktally-server` binaries |
| `make build-windows` | Cross-compile static Windows 64-bit tray binary `dist/opentally-bridge.exe` (`CGO_ENABLED=0`) |
| `make mock-tally` | Launch local Mock Tally Server on `127.0.0.1:9000` with synthetic backup data |
| `make checksums` | Generate `dist/SHA256SUMS.txt` for `.exe` artifacts in `dist/` |
| `make clean` | Delete `dist/` and `.mocktally-data/` |

## Building the Windows Binary & Inno Setup Installer

### Static Windows `amd64` Cross-Compile (macOS / Linux / Windows)

```bash
# Using Makefile
make build-windows VERSION=1.0.0
make checksums

# Or directly with Go (zero CGO)
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
  go build -trimpath -ldflags="-s -w -H=windowsgui" \
  -o dist/opentally-bridge.exe ./cmd/opentally-bridge
```

### Compiling the Inno Setup 6 Per-User Installer (Windows)

```powershell
# Standard unsigned per-user installer -> dist\opentally-bridge-setup-1.0.0.exe
iscc.exe /DAppVersion=1.0.0 /DSourceBin=..\dist\opentally-bridge.exe installer\opentally-bridge.iss

# Optional Authenticode signing (Azure Trusted Signing / signtool)
iscc.exe /DAppVersion=1.0.0 /DSIGNTOOL="ot_sign" `
  /S"ot_sign=signtool.exe sign /fd SHA256 /tr http://timestamp.acs.microsoft.com /td SHA256 $f" `
  installer\opentally-bridge.iss
```

Tagged releases (`git tag v1.0.0 && git push origin v1.0.0`) trigger [.github/workflows/release.yml](.github/workflows/release.yml), which verifies `go vet` + `go test`, compiles `opentally-bridge.exe` and the Inno Setup installer on `windows-latest`, runs optional **Azure Trusted Signing** or **SignPath.io** code signing when repository secrets are configured, generates `SHA256SUMS.txt`, and publishes the GitHub Release automatically.

## OpenTally Wire Protocol v1.1 Quick Reference

Every authenticated post-pairing request includes:

- `Authorization: Bearer <device_token>`
- `X-Tally-Timestamp`: Unix epoch seconds (UTC)
- `X-Tally-Nonce`: Fresh cryptographic hex nonce regenerated on every retry attempt
- `X-Tally-Signature`: Lowercase hex `HMAC-SHA256(hmac_secret, canonical_string)`
- `X-Idempotency-Key`: Deterministic idempotency key on ingest/mutation endpoints (empty string when unused)
- `Content-Encoding: gzip`: Applied to JSON ingest payloads (`<=500` rows per chunk); raw binary chunk `PUT` uploads send `X-Chunk-Sha256` instead of hashing an in-memory copy of the body

Canonical string format:

```text
METHOD + "\n" + RAW_PATH + "\n" + TIMESTAMP + "\n" + NONCE + "\n" + IDEMPOTENCY_KEY + "\n" + BODY_SHA256
```

### 16 Protocol Endpoints

| # | Group | Method & Path | Purpose |
| --- | --- | --- | --- |
| 1 | Lifecycle | `POST /api/tally-sync/v1/pair` | Exchange one-time `XXXX-XXXX` pairing code for `device_token` + `hmac_secret` |
| 2 | Lifecycle | `POST /api/tally-sync/v1/token/rotate` | Zero-downtime dual-credential rotation (`rotate_credentials: true`) |
| 3 | Lifecycle | `POST /api/tally-sync/v1/heartbeat` | Liveness, Tally version/edition, loaded companies, diagnostics & wake flags |
| 4 | Lifecycle | `POST /api/tally-sync/v1/companies/register` | Deterministic company registration keyed by `identity_hash` |
| 5 | Ingest | `POST /api/tally-sync/v1/ingest/masters` | Gzipped `<=500`-row master chunks (units, voucher types, groups, godowns, items, ledgers) |
| 6 | Ingest | `POST /api/tally-sync/v1/ingest/vouchers` | Gzipped `<=500`-voucher delta chunks with paired-extent watermarks |
| 7 | Ingest | `POST /api/tally-sync/v1/ingest/balances` | Paired-extent stock/ledger closing balances and pending bills |
| 8 | Ingest | `POST /api/tally-sync/v1/ingest/reconcile` | `Alt+D` hard-delete tombstones and Automatic `_vchnumber` shift patches |
| 9 | Ingest | `POST /api/tally-sync/v1/ingest/reports` | 13 authoritative Financial & Inventory report snapshots with HTML-unescaped SHA-256 |
| 10 | Outbox | `POST /api/tally-sync/v1/outbox/lease` | Mutating lease claim for pending/verifying Tally write or cancel jobs |
| 11 | Outbox | `POST /api/tally-sync/v1/outbox/{jobId}/ack` | Verified execution verdict (`confirmed` / `failed` / `blocked`) + audit XML |
| 12 | Backup | `POST /api/tally-sync/v1/backups/init` | Start `.otbak` upload session (`presigned_multipart` or `relay`) |
| 13 | Backup | `PUT /api/tally-sync/v1/backups/{uuid}/chunks/{index}` | Upload raw 8 MiB encrypted relay chunk signed via `X-Chunk-Sha256` |
| 14 | Backup | `GET /api/tally-sync/v1/backups/{uuid}/status` | Query resumable chunk completion state & refresh presigned S3/R2 part URLs |
| 15 | Backup | `POST /api/tally-sync/v1/backups/{uuid}/complete` | Finalize upload and verify end-to-end ciphertext SHA-256 |
| 16 | Backup | `GET /api/tally-sync/v1/backups/{uuid}/download-url` | Fetch short-lived download URL for 1-click Side-by-Side Restore |

## Contributing, Changelog & License

- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md)
- **Changelog:** See [CHANGELOG.md](CHANGELOG.md)
- **License:** MIT License — see [LICENSE](LICENSE) and [NOTICE](NOTICE)
