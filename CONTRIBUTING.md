# Contributing to OpenTally Bridge

Thank you for contributing to **OpenTally Bridge** (`github.com/opentally/opentally-bridge`)! This project is a clean-room, vendor-neutral **MIT** open-source connector for TallyPrime and Tally.ERP 9.

## Clean-Room & Vendor-Neutral Policy

All contributions MUST remain strictly vendor-neutral and clean-room MIT:

- **Zero vendor hardcoding:** Never hardcode store names, domains, API URLs, customer identities, GSTINs, or proprietary brand strings anywhere in source code, fixtures, tests, installers, or documentation.
- **Zero `.tdl`/`.tcp` artifacts inside Tally:** All read/write operations must use official Tally XML-over-HTTP requests and inline request-scoped TDL definitions only.
- **Pure Go (`CGO_ENABLED=0`):** Never introduce CGO dependencies. The entire connector — including SQLite (`modernc.org/sqlite`), Win32 system tray (`Shell_NotifyIconW`), Windows DPAPI (`CryptProtectData`), and Windows VSS COM (`vssapi.dll` / `ole32.dll`) — must cross-compile cleanly from macOS/Linux to Windows `amd64` with `CGO_ENABLED=0`.
- **Clean-room attribution:** If you reference public architectural techniques, implement them independently and add appropriate credit in [NOTICE](NOTICE).

## Local Development Without Windows or Tally

You do not need a Windows machine or a Tally license to develop or test `opentally-bridge`. The repository ships with a stateful Mock Tally Server (`internal/tally/mocktally` and `cmd/mocktally-server`) that emulates TallyPrime 3.0+ (Release 7.1) and Tally.ERP 9 (Release 6.6.3) XML-over-HTTP behavior, including UTF-16LE BOM wire encoding, `&#4;` system-name prefixes, `VOUCHERNUMBERSERIES.*`, 14 voucher creates, full-body `ACTION="Cancel"`, P&L/Balance Sheet/Trial Balance reports, and synthetic company data folders for encrypted backups.

### Prerequisites

- Go **1.24+**
- `make` (optional; all targets are standard `go` commands)
- Inno Setup 6 (`iscc.exe`, only needed when compiling the Windows setup installer locally)

### Quick Dev Loop

```bash
# 1. Start the local Mock Tally Server (TallyPrime 3.0+ mode with synthetic backup files)
make mock-tally

# Or customize port, Tally mode, company name, and data directory directly:
go run ./cmd/mocktally-server \
  --addr 127.0.0.1:9000 \
  --mode prime \
  --company "Demo Hardware Pvt Ltd" \
  --data-dir ./.mocktally-data

# 2. In a second terminal, run static analysis and the full test suite
make vet
make test

# 3. Cross-compile the static Windows 64-bit executable and compute SHA-256 checksums
make build-windows
make checksums
```

## Accounting Safety & Protocol Invariants

Before modifying `internal/tally/`, `internal/syncer/`, `internal/outbox/`, `internal/backup/`, or `internal/cloud/`, verify that your change preserves every core safety invariant:

1. **Money is always integer paise (`int64`):** Never represent voucher or ledger monetary values with floating-point arithmetic.
2. **Never emit `ACTION="Delete"`:** Hard deletes are permanently disabled in `internal/tally/envelopes/` and `internal/outbox/`. Use full-body `ACTION="Cancel"` with read-back verification instead.
3. **Never retry writes or heavy reads:** `TallyGate` enforces single-flight priority (`WRITE > LIGHT_READ > HEAVY_READ`), 500 ms minimum spacing, and strict `RetrySingleAttempt` on writes, heavy exports, and `ErrResponseBodyFailed`.
4. **Zero-torn backup guarantee:** Mode B quiescent backups must abort, delete temporary staging, and retry whenever any file or company extent (`AltMstId`/`AltVchId`) mutates during copy.
5. **Local UI hardening:** The local UI on `127.0.0.1:19450` must stay loopback-bound with strict `Host`/`Origin` DNS-rebinding rejection (`403`) and per-launch CSRF tokens on every state-changing `POST`. Never mutate state inside `GET` handlers.
6. **Wire Protocol v1.1 compatibility:** Preserve the canonical HMAC signing format (`METHOD\nRAW_PATH\nTIMESTAMP\nNONCE\nIDEMPOTENCY_KEY\nBODY_SHA256`), fresh nonce/timestamp on retries, and `X-Chunk-Sha256` signing for raw binary chunk `PUT` uploads.

## Pull Request Checklist

Before opening a pull request, confirm all of the following pass locally:

- `go vet ./...` reports zero warnings.
- `CGO_ENABLED=0 go test -count=1 ./...` passes 100% of packages (and `go test -race -count=1 ./...` where CGO is available).
- `CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w -H=windowsgui" -o dist/opentally-bridge.exe ./cmd/opentally-bridge` builds cleanly.
- New behavior includes deterministic tests using `internal/tally/mocktally` (never requiring a live Tally server).
- Documentation (`README.md`, `CHANGELOG.md`) is updated if CLI flags, endpoints, or configuration fields changed.

## Security Disclosures

Please do not open public GitHub issues for suspected security vulnerabilities (credential storage, local UI CSRF/DNS-rebinding, `.otbak` cryptography, or Wire Protocol signing). Report security issues privately via GitHub Security Advisories on the repository so maintainers can coordinate a fix and release.
