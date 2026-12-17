# Local Insider Leak Detection

A local, opt-in prototype that watches a chosen folder, fingerprints supported document text, and compares those fingerprints with text in outbound browser requests routed through mitmproxy. The comparison runs on this computer. The database stores file paths and matching fingerprint counts, **not document text or HTTP bodies**; Ollama receives only derived tiers and match metadata.

## Requirements

- Python 3.11+
- Ollama with `qwen2.5:1.5b`
- Project dependencies, including mitmproxy: `python -m pip install -r requirements.txt`

## One-command local run

From the project directory, close any older watcher, worker, or mitmproxy terminals, then start:

```powershell
python -m core.application --watch-directory data
```

This indexes supported files already in `data`, watches for changes, starts mitmdump on `127.0.0.1:8080`, starts the Ollama-backed processor, and opens the live dashboard at `http://127.0.0.1:8765`. The dashboard includes indexed-file, request, match, and alert summaries; searchable/filterable activity; risk distribution; and recent review episodes. It refreshes automatically and is served only on localhost. Press Ctrl+C in the terminal to stop all services. Use `--no-model` to test without Ollama or `--no-browser` to start the dashboard without opening a browser tab.

The monitor does not alter Windows proxy settings or install certificates. In a separate test browser profile, configure its HTTP/HTTPS proxy as `127.0.0.1:8080`. For HTTPS inspection, mitmproxy's CA must be trusted by the test browser/environment; while the proxy is running, open `http://mitm.it` in that browser to get the CA instructions. Chrome profiles share Windows certificate trust, so use a disposable Windows account or VM rather than trusting this CA in your everyday account. Never proxy ordinary browsing or real confidential data.

Example Chrome launch for an isolated profile:

```powershell
$chrome = "$env:ProgramFiles\Google\Chrome\Application\chrome.exe"
if (-not (Test-Path $chrome)) {
    $chrome = "${env:LOCALAPPDATA}\Google\Chrome\Application\chrome.exe"
}
if (-not (Test-Path $chrome)) {
    $chrome = "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe"
}
$profile = Join-Path $env:TEMP ("ChromeMitmTest-" + [guid]::NewGuid().ToString("N"))
& $chrome "--user-data-dir=$profile" "--proxy-server=http://127.0.0.1:8080" --no-first-run
```

For a one-time terminal snapshot of the database, run `python -m dashboard.app`; add `--watch` to follow updates if the services are running separately. To use the browser dashboard independently, run `python -m dashboard.web`.

## Synthetic test

The project includes `data\contracts\confidential_synthetic_proxy_test.txt`, which contains synthetic repeated text only. Start the monitor, launch the isolated proxied browser, then upload that file or paste a continuous excerpt of at least eight words from it into a web form. The file watcher indexes it on startup. A match should appear in the terminal feed and create an episode after the processor runs.

To generate another synthetic test file after the watcher starts:

```powershell
Set-Content .\data\contracts\confidential_synthetic_demo.txt `
  "SYNTHETIC TEST ONLY. No real personal or confidential information."
```

Small pasted text can still match by content even below the upload-size threshold. Multipart uploads and requests with bodies of at least 1 MiB are also recorded as upload candidates. The proxy checks outbound POST/PUT/PATCH bodies and URL query values; it does not inspect response bodies or non-HTTP traffic.

## Content matching scope and privacy

- Supported local file types: UTF-8 text (`.txt`, `.md`, `.csv`, `.log`, `.json`, `.xml`, `.html`, `.yaml`) and PDFs with extractable text. Scanned/image-only PDFs, encrypted PDFs, DOCX, and files over 20 MiB are not fingerprinted.
- Matching normalizes text and compares hashes of overlapping eight-word phrases. It detects exact copied phrases, not paraphrases; matches can still be coincidental.
- The file watcher reads supported files locally. The proxy inspects eligible request text in memory. Raw file text and request bodies are neither written to SQLite nor sent to Ollama.
- SQLite stores fingerprint hashes, paths, event metadata, matched-file paths/counts, model output, and episodes. Fingerprint hashes and paths can still be sensitive; protect the database. There is no automatic purge.
- HTTPS interception exposes decrypted traffic to the local proxy process. Use only a disposable test browser/account and synthetic data. This system does not block traffic.
- File open/read events and process/browser-tab attribution are not monitored.

## Configuration and checks

- Destination tiers: `config\domains.yaml`
- File sensitivity rules: `config\sensitivity_rules.yaml`
- Database path: `INSIDER_DB_PATH` (default `storage\episodes.db`)
- Upload-candidate threshold: `INSIDER_UPLOAD_THRESHOLD_BYTES` (default 1 MiB)

Run tests and the small synthetic rule evaluation:

```powershell
python -m pytest
python -m eval.run_eval
```
