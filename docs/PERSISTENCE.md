# Backend State Persistence & Restart Lifecycle Policy

This document defines the persistence contract, lifecycle boundaries, and retention policies for Best Practices Doctor data across backend restarts (Phase 5, Task S5.6).

---

## 1. Persistence Matrix

| Data Class | Storage Location | Survives Restart? | Ownership & Retention | Pruning Strategy |
|---|---|---|---|---|
| **App Settings** | `$APP_DATA/app_settings.json` | **Yes** | BPD Application | Single file, overwritten atomically on change. |
| **Project Baselines** | `$APP_DATA/baselines/<slug>/<fingerprint>.json` | **Yes** | BPD Application | Bounded per project slug; user can clear or regenerate. |
| **Fix History** | `$APP_DATA/fix_history/<project_hash>.json` | **Yes** | BPD Application | Bounded per project hash; records applied/reverted auto-fixes. |
| **Remediation Runs** | `$APP_DATA/remediation_runs/<run_id>/` | **Yes** (bounded) | BPD Application | Pruned on startup/run creation: max 20 runs, max 14 days retention. |
| **Active Scan Jobs** | Process Memory (`_scan_jobs`) | **No** | Ephemeral runtime | In-memory only; cleanly dropped on restart. |
| **Discovery Files** | `$APP_DATA/bpd-discovery-<run_id>.json` | **No** | Launcher handshake | Ephemeral; removed on backend clean shutdown. |
| **Project Suppressions** | `<target-project>/.bpd-suppressions.json` | **Yes** | Target Project (Git-trackable) | Owned by project repo; transactional file-locked updates. |
| **Agent Rule Packs** | `<target-project>/.bpdoctor/agent/*` | **Yes** | Target Project (Exported) | Written only on explicit user export action. |

---

## 2. Invariant Guarantees

1. **Zero Scanned-Project Writes during Scan/Preview:**
   Normal scans and fix previews never write to the target repository. Baselines and run logs stay exclusively within `$APP_DATA`.
2. **Bounded Recovery State:**
   No unbounded growth. Remediation run folders and temporary workspaces are automatically pruned when exceeding the 20-run or 14-day limit.
3. **Graceful Job Recovery:**
   If the backend process terminates unexpectedly mid-scan, clients receive connection errors or failure status. On restart, the client re-initiates scan requests cleanly without corrupted partial state.
4. **Isolation:**
   Each project's baselines, suppressions, and fix histories are strictly isolated by cryptographic hash (`project_hash` / `slug`), preventing cross-project state pollution.

---

## 3. Network, Ports & Handshake Protocol

- **Default Web Port:** `8000` (browser mode default).
- **Default Desktop Port:** `50401` (initial dynamic port scan candidate).
- **Handshake File:** `bpd-discovery-<run_id>.json` written atomically (`.tmp` -> rename) into the user app data directory.
- **Discovery Search Order:**
  - `~/.best-practices-doctor`
  - `%APPDATA%/com.bestpractices.doctor` (Windows)
  - `~/Library/Application Support/com.bestpractices.doctor` (macOS)
  - `~/.local/share/com.bestpractices.doctor` or `$XDG_DATA_HOME/com.bestpractices.doctor` (Linux)
- **Security Defaults:**
  - Loopback host binding (`127.0.0.1`, `localhost`, `::1`).
  - Ephemeral bearer security token generated per run and shared exclusively via the atomic discovery file.
  - Non-loopback binding automatically enforces authentication.

