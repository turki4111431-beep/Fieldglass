# Optional offline analyzers on Windows

Fieldglass 0.8.4 supports these optional analyzers on Windows x64. Its native analyses work immediately. Setup needs access to the pinned upstream downloads or a local copy of those archives. The analyzers run without external traffic, Docker, or API credits. The [review guide](REVIEW_GUIDE.md) explains how the reports preserve provenance and distinguish passive observations from operator decisions.

## Set up

Extract the Fieldglass source ZIP, open PowerShell in the extracted `fieldglass` folder, and run:

```powershell
.\tools\setup-offline-tools.ps1
```

The script installs verified files in `%LOCALAPPDATA%\Fieldglass\OfflineTools`. Use `-Tool Zap` or `-Tool Gitleaks` to install one. For offline setup, use `-ArchiveDirectory C:\path\to\official-archives` with the exact filenames listed in [the pin manifest](data/offline-tools.json). Setup checks archive SHA-256 digests and the contained file digests. Fieldglass also checks the installed files before each run. To use a different install directory, pass `-Directory` at setup and set `$env:FIELDGLASS_OFFLINE_TOOLS` to that directory before starting Fieldglass.

## Run

- **ZAP** — Import an authorized HAR in Fieldglass. Open **Website review** and click **Run ZAP on approved HAR**. ZAP imports recorded messages and waits for its passive queue to finish. The integration uses the recorded metadata and bodies as supplied. Fieldglass’s native analysis reports any recovered representations separately.
- **Gitleaks** — Authorize a local source folder or import a supported source file. Open **Projects** and click **Run Gitleaks on approved source**. It uses pinned built-in rules on the selected file or folder, with Git history and repository rule overrides excluded.
- Open **Evidence** to review location and tool provenance. Export HTML or JSON from **Reports**. The **Cancel** button ends an optional run without saving partial results.

The CLI equivalents are `zap PROJECT_ID` and `gitleaks PROJECT_ID`. Use `projects` to list local project IDs.

## Scope and limits

- ZAP accepts HARs up to 48 MiB. Fieldglass’s native HAR importer has its own larger limit. Export recorded payloads and response content when authorized, and capture the original response when a later HTTP 304 depends on it. ZAP reports verified import counts, observed capture gaps and exclusions. Per-rule ZAP execution counts are unavailable. A repeated method and URL can leave multiple candidate capture entries.
- Gitleaks stages regular UTF-8 files up to 8 MiB each, 128 MiB total and 8,000 eligible files. It excludes HAR files, links, Git metadata, known build and vendor trees, and oversized or binary files. Matches are redacted observations that need context.
- Runtime uses a zero-capability Windows AppContainer and a terminating Job Object. ZAP binds its required listener to loopback with the API disabled. If sandboxing, integrity checks, import verification or completion fails, Fieldglass reports the failure and retains previous runs. A failed ZAP analysis saves a native-only result with a separate ZAP failure message. The CLI returns a nonzero exit code for that failure.

## Pinned tools and licensing

- ZAP 2.17.1 and the selected bundled add-ons are installed from the official cross-platform release. The manifest pins each add-on. ZAP is Apache-2.0, with additional bundled notices retained by setup. [Release](https://github.com/zaproxy/zaproxy/releases/tag/v2.17.1) · [License](https://github.com/zaproxy/zaproxy/blob/v2.17.1/LICENSE)
- Gitleaks 8.30.1 is MIT licensed. The allowed rule-ID catalog is derived from that release. [Release](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1) · [Catalog license](data/gitleaks-LICENSE.txt)
- Eclipse Temurin JRE 21.0.13.1+2 is GPLv2 with the Classpath Exception. Setup retains the runtime’s legal notices. [License terms](https://adoptium.net/docs/faq/#is-eclipse-temurin-free-to-use)

The Fieldglass downloads contain Fieldglass executables and source. Setup acquires vendor binaries directly from the pinned releases.
