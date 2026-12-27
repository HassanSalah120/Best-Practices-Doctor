# Best Practices Doctor

Best Practices Doctor is a local-first desktop analyzer for Laravel, PHP, React, Inertia, and Tailwind codebases. It combines AST-based inspection, architecture-aware rules, stable finding fingerprints, and evidence-focused remediation guidance.

## What it includes

- Python/FastAPI analysis backend
- React and Vite user interface
- Tauri desktop shell
- Laravel, PHP, React, Tailwind, accessibility, security, performance, and DevOps rules
- Startup, balanced, and strict analysis profiles
- Project architecture detection and context-aware rule calibration
- Incremental scanning, baselines, suppression management, SARIF, and PR-gate support
- Optional MCP bridge for agent-assisted workflows

## Repository layout

- `backend/` — Python/FastAPI analyzer, rules, schemas, and backend tests
- `frontend/` — React/Vite user interface
- `tauri/` — Tauri desktop shell and Rust application code
- `bpdoctor-mcp/` — optional MCP bridge package
- `scripts/` — shared tooling and macOS helpers
- `bpd.ps1` — unified Windows setup, run, build, and smoke-test entry point
- `docs/` — platform and contributor documentation

Keep generated dependencies and build output out of version control: `backend/.venv`, `frontend/node_modules`, `bpdoctor-mcp/node_modules`, and `tauri/src-tauri/target` are recreated by setup/build commands.

## Install the packaged application

Normal users do **not** need Node.js, Python, Rust, npm, Cargo, or the source repository.

- Windows 10/11 x64: download the Windows artifact from a successful GitHub Actions run or a tagged GitHub Release. Use the NSIS `.exe`, the `.msi`, or extract the portable ZIP and run `Best Practices Doctor.exe`. See the [Windows guide](docs/windows.md).
- macOS Apple Silicon: download the `.dmg` artifact or tagged release. See the [macOS guide](docs/macos.md).

The installer contains the compiled React interface, Tauri desktop shell, and packaged Python analysis backend. On Windows, the installer silently installs Microsoft Edge WebView2 only when the system does not already provide it.

GitHub Release assets are built when a `v*` tag is pushed. The CI workflow also produces temporary downloadable artifacts for every main-branch build.

## Build or run from source

Only contributors and source-build users need:

- Node.js 20 LTS or newer
- Python 3.11 or newer
- Rust installed through [rustup](https://rustup.rs/) for the desktop application
- Xcode Command Line Tools on macOS (`xcode-select --install`)

Clone the repository, then run:

```shell
npm run setup
npm start
```

`npm start` is the canonical application command. It performs a lightweight setup check and starts the Tauri desktop application. Tauri owns the frontend and Python backend lifecycle, including startup, authenticated backend discovery, and shutdown.

Windows contributors can also double-click `setup.cmd` once and then use `start.cmd`.
macOS contributors can use the same npm commands or run `bash scripts/macos/setup.sh` and `bash scripts/macos/start.sh` directly.

Windows installers and an Apple Silicon `.dmg` are built by [GitHub Actions](https://github.com/HassanSalah120/Best-Practices-Doctor/actions). Unsigned CI artifacts are intended for testing; public distribution should use code-signed Windows installers and an Apple-signed/notarized macOS bundle.

### Browser-only mode

```shell
npm run web
```

### Contributor mode with MCP

```powershell
npm run dev:full
```

Contributor mode starts the desktop app plus the MCP bridge and service monitoring. It is intentionally separate from normal application startup.
The combined `dev:full` monitor is currently a Windows contributor convenience. On macOS, run `npm start` and `npm run mcp` in separate Terminal tabs after `npm run setup:mcp`.

## Optional OpenCode AI audit

Completed scan reports can be audited with OpenCode Zen's `big-pickle` model from the report's **Tools** tab. AI analysis is deliberately post-scan and opt-in: BPD never uploads project source automatically.

Configure the backend environment before running `npm start`:

```powershell
# Windows PowerShell
$env:BPD_OPENCODE_API_KEY = "your-opencode-zen-key"
$env:BPD_OPENCODE_MODEL = "big-pickle"
npm start
```

```bash
# macOS / Linux
export BPD_OPENCODE_API_KEY="your-opencode-zen-key"
export BPD_OPENCODE_MODEL="big-pickle"
npm start
```

Optional settings:

- `BPD_OPENCODE_URL` defaults to `https://opencode.ai/zen/v1`.
- `BPD_OPENCODE_ALLOWED_MODELS` is a comma-separated allow-list and defaults to the configured model.
- Remote provider URLs must use HTTPS; HTTP is accepted only for localhost-compatible development providers.
- Non-OpenCode remote hosts are rejected unless `BPD_OPENCODE_ALLOW_CUSTOM_HOST=true` is set explicitly for a trusted compatible provider.

Every AI request requires explicit approval because finding metadata leaves the machine. Source context is a separate opt-in choice. When enabled, BPD blocks common secret-bearing files, redacts common credential patterns, batches findings by exact fingerprint, and reports omitted or unassessed findings instead of silently fabricating an AI result. Redaction is best-effort and is not a guarantee that source is free of confidential information.

OpenCode states that data collected by Big Pickle during its free period may be used to improve the model. Review the current [OpenCode Zen privacy information](https://opencode.ai/docs/zen) before sharing proprietary code.

## Runtime Contract Guard

The Runtime Contract Guard always performs static Laravel route, request/DTO, and Inertia contract checks. In `hybrid` mode it also probes eligible local `GET`/`HEAD` routes. A clean static result is reported separately from runtime coverage: if the target application is not running, the report is marked **Runtime unavailable** rather than presented as runtime-clean.

Dynamic route discovery uses `php artisan route:list --json`. PHP is discovered from `PATH` and common Windows/macOS installations. If the desktop application cannot see the same PHP installation as your terminal, set its executable explicitly before starting BPD:

```powershell
$env:BPD_PHP_BINARY = "C:\xampp\php\php.exe"
npm start
```

```bash
export BPD_PHP_BINARY="$(command -v php)"
npm start
```

For runtime probes, start the analyzed Laravel application at its local `APP_URL` (or supply the guard's local runtime URL). Mutating routes are never sent to the running application by the default safe probe flow. Their generated Pest artifacts are reviewable smoke-test scaffolds: add the correct factories, authentication, and domain-valid payloads before committing them to the analyzed project.

## Commands

| Command | Purpose |
|---|---|
| `npm start` | Start the desktop application |
| `npm run check` | Validate desktop startup prerequisites without launching |
| `npm run web` | Start the backend and browser UI without Tauri |
| `npm run dev:clean` | Free the app ports, then start the desktop application |
| `npm run dev:full` | Start desktop, backend discovery, MCP, and monitoring on Windows |
| `npm run setup` | Install Python, frontend, and Tauri dependencies for the current platform |
| `npm run setup:mcp` | Install normal dependencies plus the optional MCP bridge |
| `npm test` | Run backend and frontend tests |
| `npm run build` | Build the frontend and MCP bridge |
| `npm run build:windows` | Build Windows NSIS, MSI, and portable packages on Windows |
| `npm run build:mac` | Build a native macOS app and DMG on the current Mac |
| `npm run lint` | Run frontend linting |

## Project layout

```text
Best-Practices-Doctor/
├── backend/          Python analysis engine and FastAPI service
├── frontend/         React application
├── tauri/            Desktop shell and backend sidecar lifecycle
├── bpdoctor-mcp/     Optional MCP bridge
├── scripts/          Shared development tooling
└── docs/             Public architecture and analyzer documentation
```

The analysis pipeline is organized as:

```text
detect project → build facts → run rules → score → report
```

Raw AST facts, derived metrics, and rule findings are kept separate. Rules should emit evidence-backed hypotheses and prefer false negatives over conclusions that cannot be supported by local code structure.

## Development

Run individual checks from the repository root:

```shell
npm run test:backend
npm run test:frontend
npm run build:frontend
npm run build:mcp
```

The desktop shell starts the backend from `backend/.venv` during development. Production bundles use the packaged Python sidecar, so end users do not install Python or backend packages.

Runtime discovery files, MCP tokens, logs, local suppressions, generated reports, caches, and analyzer calibration notes are excluded from version control. `mcp-config-portable.json` is a token-free example; contributor mode writes usable runtime configuration under `.bpdoctor/runtime/`.

## API

Useful endpoints include:

- `GET /api/health`
- `POST /api/scan`
- `GET /api/scan/{job_id}`
- `GET /api/scan/{job_id}/events`
- `GET /api/rulesets`
- `GET /api/scan/{job_id}/project-map`
- `GET /api/scan/{job_id}/project-explainer`
- `GET /api/ai/status`
- `GET /api/ai/models`
- `POST /api/scan/{job_id}/ai-analyze`
- `GET /api/scan/{job_id}/ai-analysis`

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) for the development workflow and [SECURITY.md](SECURITY.md) for private vulnerability reporting.

## License

Licensed under the [MIT License](LICENSE).
