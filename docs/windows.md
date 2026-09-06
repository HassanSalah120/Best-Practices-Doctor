# Running Best Practices Doctor on Windows

## Recommended: packaged application

Windows users do not need Node.js, npm, Python, Rust, Cargo, or a cloned source repository.

Download one of these x64 packages from a tagged GitHub Release or from the **Artifacts** section of a successful **CI** run:

- `best-practices-doctor-windows-x64` artifact containing an NSIS setup `.exe` and an `.msi`;
- `Best-Practices-Doctor-Windows-x64-portable.zip` for a no-install copy.

For the portable edition, extract the entire ZIP and run `Best Practices Doctor.exe`. Keep `python-backend.exe` beside it; that file is the packaged local analysis service.

The Windows installer checks for Microsoft Edge WebView2 and installs it silently when necessary. WebView2 is the desktop web-rendering component, not a developer toolchain.

CI packages are currently unsigned and Windows SmartScreen may display an unrecognized-publisher warning. Verify that the file came from this repository's successful GitHub workflow. Public releases should be signed with a trusted Windows code-signing certificate.

## What is packaged

The Windows installer includes:

- the compiled React user interface;
- the native Tauri application executable;
- the PyInstaller-packaged Python/FastAPI analyzer and parser dependencies;
- built-in rulesets and analyzer resources.

Optional OpenCode analysis still requires network access and a user-supplied API key. The optional MCP bridge is a separate developer/agent integration and is not required for desktop scanning.

Laravel static scanning does not require PHP on the BPD machine. Dynamic `artisan route:list` discovery and live runtime probes necessarily require the analyzed Laravel project to have its own compatible PHP/runtime environment available.

## Building the installer from source

This section is for contributors only. Install Node.js 20+, Python 3.11+, and Rust, then run from the repository root:

```powershell
npm run setup
npm run build:windows
```

The build produces:

```text
tauri/src-tauri/target/x86_64-pc-windows-msvc/release/bundle/nsis/*.exe
tauri/src-tauri/target/x86_64-pc-windows-msvc/release/bundle/msi/*.msi
dist/Best-Practices-Doctor-Windows-x64-portable.zip
```

Build tools are required only on the machine compiling these packages, not on machines running them.
