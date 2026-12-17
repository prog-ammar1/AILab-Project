# Local Insider Leak Detection

A local, opt-in prototype that watches a chosen folder, fingerprints document content, and compares those fingerprints with text in outbound browser requests routed through mitmproxy. The comparison runs on this computer. The database stores file digests, fingerprint hashes, and paths, **not document text or HTTP bodies**; Ollama receives only derived tiers and match metadata.

## Requirements

- Python 3.11+
- Ollama with `qwen2.5:1.5b`
- Project dependencies, including mitmproxy: `python -m pip install -r requirements.txt`

## One-command local run

From the project directory, close any older watcher, worker, or mitmproxy terminals, then start:

```powershell
python -m core.application --watch-directory data
```

This indexes files already in `data`, watches for changes, starts mitmdump on `127.0.0.1:8080`, starts the Ollama-backed processor, and opens the live dashboard at `http://127.0.0.1:8765`. On Windows it also detects and watches removable drives, scanning their files locally for copies of indexed files. The dashboard includes indexed-file, request, match, USB, and alert summaries; searchable/filterable activity; risk distribution; and recent review episodes. It refreshes automatically and is served only on localhost. Press Ctrl+C in the terminal to stop all services. Use `--no-model` to test without Ollama, `--no-browser` to start without opening a browser tab, or `--no-usb-monitor` to disable removable-drive monitoring.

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

To test content matching and copy alerts without using real documents, start the monitor and create a synthetic file in its watched folder:

```powershell
$testFile = ".\data\contracts\confidential_synthetic_copy_test.txt"
Set-Content -Encoding utf8 $testFile "SYNTHETIC ONLY. amber mountain carries the quiet signal across seven green fields for local copy detection testing."
```

After the file is indexed, copy it onto a removable USB drive, rename the USB copy, and delete it while the monitor is running. The activity feed should show the copy, rename, and deletion linked to the source file; the copy creates a review episode. Small pasted text can still match by content even below the upload-size threshold. Multipart uploads and requests with bodies of at least 1 MiB are also recorded as upload candidates. The proxy checks outbound POST/PUT/PATCH bodies and URL query values; it does not inspect response bodies or non-HTTP traffic.

## Content matching scope and privacy

- The selected watch folder is scanned recursively. When a file is created, modified, renamed, or deleted there, the activity feed records the change. Copies within that folder are compared with previously indexed files and their source relationship follows a rename; deleting a tracked copy creates a separate audit event.
- On Windows, removable volumes reported by Windows as removable are discovered every two seconds by default. Each detected volume is scanned on connection and watched while mounted. Files that match a protected file create a review episode; renames preserve the source relationship, and deletions are recorded with that relationship. A disconnect is recorded when the drive is unplugged, but the monitor cannot report individual files deleted while the drive is disconnected.
- Exact copies are detected by SHA-256 regardless of filename or file type, for files up to 20 MiB. For outbound POST/PUT/PATCH requests with bodies up to 20 MiB, the proxy also compares the body digest and individual multipart file-part digests with indexed file digests; only byte-identical uploads can match this way. Text files, extractable PDFs, Word (`.docx`/`.docm`), Excel (`.xlsx`/`.xlsm`), PowerPoint (`.pptx`/`.pptm`), OpenDocument (`.odt`/`.ods`/`.odp`), and ZIP archives are also inspected locally for text. ZIPs can contain supported documents; common Office containers are recognized even if renamed. Archive inspection is limited to 1,000 entries, 20 MiB expanded content, and two nested archive levels. Extracted text can match when at least eight phrase fingerprints overlap; this catches some edited copies but may produce coincidental matches. Older binary Office files (`.doc`/`.xls`/`.ppt`), scanned/image-only documents, and encrypted archive contents are not text-extracted, though byte-identical copies can still match by SHA-256.
- Larger than 20 MiB files are not checked for copies. External USB disks that Windows presents as fixed drives may not be discovered by removable-volume monitoring.
- File bytes and supported document text are read locally for hashing and matching. The proxy inspects eligible request text in memory. Raw file text and request bodies are neither written to SQLite nor sent to Ollama.
- SQLite stores fingerprint hashes, file digests, paths, copy relationships, event metadata, matched-file paths/counts, model output, and episodes. These hashes and paths can still be sensitive; protect the database. There is no automatic purge.
- HTTPS interception exposes decrypted traffic to the local proxy process. Use only a disposable test browser/account and synthetic data. This system does not block traffic.
- File reads and process attribution are not monitored. This does not inspect prompts sent directly to local Ollama; that requires routing the AI client through a separate local inspection gateway.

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
