# Local Insider Leak Detection

A local-first, opt-in prototype that watches chosen folders, fingerprints document content, and compares those fingerprints with text in outbound browser requests routed through mitmproxy. In the single-device setup, comparison and storage stay on that computer; in hub/agent mode, endpoints send file digests, fingerprint hashes, inventory metadata, and events to the hub. Raw document text and HTTP bodies are not stored or sent to Ollama; Ollama receives only derived tiers and match metadata.

## Requirements

- Python 3.11+
- Ollama with `qwen2.5:1.5b`
- Project dependencies, including mitmproxy: `python -m pip install -r requirements.txt`

## One-command local run

From the project directory, close any older watcher, worker, or mitmproxy terminals, then start:

```powershell
python -m core.application --watch-directory data
```

This indexes files already in `data`, watches for changes, starts mitmdump on `127.0.0.1:8080`, starts the Ollama-backed processor, and opens the live dashboard at `http://127.0.0.1:8765`. It also detects and watches removable drives on Windows and mounted USB block devices on Linux, scanning their files locally for copies of indexed files. Linux USB detection reads `/proc/self/mountinfo` and `/sys/class/block`; USB devices must be mounted and visible to the running user. The dashboard includes indexed-file, request, match, USB, and alert summaries; searchable/filterable activity; risk distribution; and recent review episodes. It refreshes automatically and is served only on localhost. Press Ctrl+C in the terminal to stop all services. Use `--no-model` to test without Ollama, `--no-browser` to start without opening a browser tab, or `--no-usb-monitor` to disable removable-drive monitoring.

## Hub and endpoint agents

The default command is still the all-in-one single-device setup. To monitor other computers, run the application as a hub and run `core.agent` on each endpoint. Install the project requirements on each machine; endpoint agents do not need Ollama. The hub's `--watch-directory` is the protected baseline. The endpoint agent does **not** watch a local protected folder: it downloads the hub's SHA-256 and text-fingerprint catalog, checks mounted USB files locally, and reports USB connection and matching-copy events. File bytes and extracted text are not sent to the hub.

On the hub, set a long random token and provide a TLS certificate whose SAN matches the hub hostname. Bind only to interfaces reachable by managed devices and restrict both ports with the host/network firewall:

```powershell
$env:INSIDER_AGENT_TOKEN = "<shared-long-random-token>"
python -m core.application `
  --watch-directory data `
  --proxy-host 0.0.0.0 `
  --agent-host 0.0.0.0 `
  --agent-port 8766 `
  --no-usb-monitor `
  --agent-tls-cert "C:\certs\hub.crt" `
  --agent-tls-key "C:\certs\hub.key"
```

Port `8766` is the authenticated, TLS-protected agent API. Port `8080` is the HTTP proxy; configure managed browsers to use `http://<hub-address>:8080` and install the mitmproxy CA only on authorized test/managed endpoints if HTTPS body inspection is required. Do not expose either listener to the public internet.

### Windows LAN setup with Git Bash and OpenSSL

Use the hub computer's LAN IP (find it with `ipconfig`) or a DNS name that resolves to it from every endpoint. If using an IP, keep it stable with a DHCP reservation. The name or IP used in each agent's `--server-url` must be included in the certificate's Subject Alternative Name (SAN).

In Git Bash on the hub, replace the example IP and hostname, then generate a self-signed certificate. This certificate is also the trust anchor for the agents; keep the private key on the hub:

```bash
mkdir -p ~/ailab-certs
cd ~/ailab-certs
HUB_IP=<hub_ip>
HUB_NAME=hub_pc
MSYS_NO_PATHCONV=1 openssl req -x509 -newkey rsa:3072 -sha256 -days 365 -nodes \
  -keyout hub.key -out hub.crt \
  -subj "/CN=${HUB_NAME}" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign,cRLSign" \
  -addext "extendedKeyUsage=serverAuth" \
  -addext "subjectAltName=IP:${HUB_IP},DNS:${HUB_NAME}"
```

Copy only `hub.crt` to each endpoint, for example to `C:\certs\hub.crt`; do not copy `hub.key`. If endpoints connect using a different DNS name, add it as another `DNS:<name>` in `subjectAltName`. Run the following in an elevated PowerShell on the hub to allow the agent API on private networks:

```powershell
New-NetFirewallRule -DisplayName "AILab agent API (Private LAN)" -Direction Inbound -Action Allow -Protocol TCP -LocalPort 8766 -Profile Private
```

In a PowerShell terminal on the hub, set the same long random token that will be used on all agents, then start the hub. Adjust the certificate paths to where the files were created. This command binds the optional shared browser proxy to the LAN; omit `--proxy-host 0.0.0.0` if endpoints do not need to use that proxy.

```powershell
$env:INSIDER_AGENT_TOKEN = "<shared-long-random-token>"
python -m core.application `
  --watch-directory data `
  --proxy-host 0.0.0.0 `
  --agent-host 0.0.0.0 `
  --agent-port 8766 `
  --no-usb-monitor `
  --agent-tls-cert "C:\Users\<you>\ailab-certs\hub.crt" `
  --agent-tls-key "C:\Users\<you>\ailab-certs\hub.key"
```

If using the shared proxy, run this in elevated PowerShell on the hub to allow it on private networks, then configure only authorized test browsers to use `http://<hub-IP>:8080`:

```powershell
New-NetFirewallRule -DisplayName "AILab test proxy (Private LAN)" -Direction Inbound -Action Allow -Protocol TCP -LocalPort 8080 -Profile Private
```

On each endpoint, run the agent in PowerShell with the hub's reachable IP or matching DNS name and the copied certificate:

```powershell
$env:INSIDER_AGENT_TOKEN = "<shared-long-random-token>"
python -m core.agent `
  --server-url "https://<hub_ip>:8766" `
  --ca-cert "C:\certs\hub.crt"
```

The hub dashboard remains available only on the hub at `http://127.0.0.1:8765`; do not open that port to the LAN. If an endpoint cannot connect, check that both machines can reach each other, the hub IP/name matches the certificate SAN, and the private-network firewall allows the port being used. Do not expose these services to the public internet.

### Linux LAN setup

Use the hub's LAN IP or a DNS name that resolves from every endpoint. Keep the IP stable with a DHCP reservation if using an IP. The address in the agent's `--server-url` must be included in the hub certificate's Subject Alternative Name (SAN).

On the Linux hub, generate a self-signed certificate with OpenSSL. Replace the example IP and hostname; keep `hub.key` private and copy only `hub.crt` to the agents:

```bash
umask 077
mkdir -p "$HOME/ailab-certs"
cd "$HOME/ailab-certs"
HUB_IP=192.168.1.50
HUB_NAME=hub-pc
openssl req -x509 -newkey rsa:3072 -sha256 -days 365 -nodes \
  -keyout hub.key -out hub.crt \
  -subj "/CN=${HUB_NAME}" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign,cRLSign" \
  -addext "extendedKeyUsage=serverAuth" \
  -addext "subjectAltName=IP:${HUB_IP},DNS:${HUB_NAME}"
chmod 600 hub.key
chmod 644 hub.crt
```

Set the shared token and start the hub from the project directory. Keep the certificate paths consistent with where you generated them:

```bash
export INSIDER_AGENT_TOKEN='<shared-long-random-token>'
python -m core.application \
  --watch-directory data \
  --proxy-host 0.0.0.0 \
  --agent-host 0.0.0.0 \
  --agent-port 8766 \
  --no-usb-monitor \
  --agent-tls-cert "$HOME/ailab-certs/hub.crt" \
  --agent-tls-key "$HOME/ailab-certs/hub.key"
```

The command above also makes the optional browser proxy on port `8080` reachable from the LAN. Omit `--proxy-host 0.0.0.0` if endpoints do not need to use it. If the hub uses UFW, allow the API only from your LAN subnet; add the proxy rule only if you use the shared proxy. Replace the example subnet with your actual LAN CIDR:

```bash
sudo ufw allow from 192.168.1.0/24 to any port 8766 proto tcp
# Optional shared browser proxy:
sudo ufw allow from 192.168.1.0/24 to any port 8080 proto tcp
```

On each Linux endpoint, copy `hub.crt` into `~/ailab-certs/` (do not copy `hub.key`), set the same token, and run the agent. Use the same IP or DNS name included in the certificate SAN:

```bash
mkdir -p "$HOME/ailab-certs"
chmod 644 "$HOME/ailab-certs/hub.crt"
export INSIDER_AGENT_TOKEN='<same-shared-token>'
python -m core.agent \
  --server-url "https://192.168.1.50:8766" \
  --ca-cert "$HOME/ailab-certs/hub.crt"
```

Allow outbound TCP `8766` from endpoints if their firewall restricts outbound traffic. The dashboard remains local to the hub at `http://127.0.0.1:8765`; do not open it to the LAN. For systems using firewalld or nftables instead of UFW, apply equivalent rules limited to the trusted LAN. Keep the agent running in its terminal for ongoing monitoring; this project does not install a Linux service automatically.

### Route endpoint browser traffic through the hub proxy

The hub runs mitmproxy; `core.agent` does not proxy browser traffic. On the hub, keep `--proxy-host 0.0.0.0` in the application command and allow TCP `8080` from the trusted LAN (the firewall rules above include this optional port). On each endpoint, configure the test browser's HTTP and HTTPS proxy as `http://<hub-IP-or-name>:8080`. Use `http://`, not `https://`. Do not set a machine-wide proxy unless you intend all applications on that machine to use it.

For HTTPS inspection, trust mitmproxy's CA on each authorized test endpoint/browser. Start the hub proxy once; mitmproxy creates its CA in the hub user's configuration directory:

#### Proxy Certificate to Copy to Agents From HUB 
- Linux: `~/.mitmproxy/mitmproxy-ca-cert.pem`
- Windows: `%USERPROFILE%\.mitmproxy\mitmproxy-ca-cert.pem`

#### How to import Proxy Certificate in Agents
- Windows 
Open CLI as Admin
```powershell
certutil -addstore root mitmproxy-ca-cert.cer
```

- Linux
Debain
```powershell
sudo cp mitmproxy-ca-cert.pem /usr/local/share/ca-certificates/mitmproxy.crt
sudo update-ca-certificates
```

RHEL

```powershell
sudo cp mitmproxy-ca-cert.pem /etc/pki/ca-trust/source/anchors/
sudo update-ca-trust
```

Arch Linux

```powershell
sudo trust anchor --store mitmproxy-ca-cert.pem
```


Copy only `mitmproxy-ca-cert.pem` to the test endpoints and import it into the test browser or operating-system trust store. Never distribute `mitmproxy-ca.pem` or the hub's private key. The `hub.crt` created earlier is for TLS on the agent API, not for decrypting proxied HTTPS traffic. Alternatively, with the endpoint browser already using the hub proxy, visit `http://mitm.it` and follow the instructions for that browser/device. Use a disposable test profile/device and synthetic traffic; trusting this CA allows the proxy to intercept HTTPS from that client.

If the proxy is unreachable, verify the hub was started with `--proxy-host 0.0.0.0`, TCP `8080` is allowed from the LAN, and the browser is pointed at the hub's reachable address. If HTTP works but HTTPS shows certificate errors, install mitmproxy's CA in that browser's trust store. The proxy records eligible outbound POST/PUT/PATCH request data as described below; the agent API connection on port `8766` is separate.

On each endpoint, use the same token and a CA certificate trusted for the hub API certificate. The protected folder is configured on the hub, not on the endpoint:

```powershell
$env:INSIDER_AGENT_TOKEN = "<same-shared-token>"
python -m core.agent `
  --server-url "https://hub.example:8766" `
  --ca-cert "C:\certs\internal-ca.crt"
```

For a same-machine test, start the hub and endpoint agent in separate terminals using loopback HTTP and the same token. Disable USB monitoring on the hub to prevent duplicate device events:

```powershell
# Hub terminal
$env:INSIDER_AGENT_TOKEN = "replace-with-the-same-test-token"
python -m core.application --watch-directory data --agent-host 127.0.0.1 --agent-port 8766 --no-usb-monitor

# Endpoint-agent terminal
$env:INSIDER_AGENT_TOKEN = "replace-with-the-same-test-token"
python -m core.agent --database "storage\endpoint-agent.db" --server-url "http://127.0.0.1:8766"
```

The hub indexes its protected folder and supplies the baseline fingerprints. The agent needs access to mounted USB filesystems, but not to a local protected folder. The agent downloads the catalog at startup and refreshes it every 60 seconds by default; `--fingerprint-refresh-seconds` changes that interval. Keep it running for ongoing USB monitoring; this prototype does not install itself as a Windows service or systemd unit. While connected, transient reporting failures are retried; queued events are currently in memory and may not be delivered if the agent is stopped or crashes before retry succeeds.

The hub dashboard remains local at `http://127.0.0.1:8765`. It lists indexed folders/files and sizes, endpoint IPs, and lets you assign a display name to an IP; without a mapping, the IP is shown. IP attribution uses the address observed by the hub, so NAT, VPNs, or address changes can affect it. A central proxy can compare requests against file fingerprints received from agents, including exact SHA-256 matches. Keep the hub database private because file paths and fingerprints are sensitive metadata.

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

- The selected watch folder is scanned recursively and monitored for file changes on Linux and other supported platforms by Watchdog. When a file is created, modified, renamed, or deleted there, the activity feed records the change. Copies within that folder are compared with previously indexed files and their source relationship follows a rename; deleting a tracked copy creates a separate audit event.
- On Windows, removable volumes reported by Windows as removable are discovered every two seconds by default. On Linux, mounted block-device volumes are checked against sysfs for a removable flag or USB bus path; USB drives that are unmounted or inaccessible to the user are not monitored. Each detected volume is scanned on connection and watched while mounted. Files that match a protected file create a review episode; renames preserve the source relationship, and deletions are recorded with that relationship. A disconnect is recorded when the drive is unplugged or unmounted, but the monitor cannot report individual files deleted while the drive is disconnected.
- Exact copies are detected by SHA-256 regardless of filename or file type, for files up to 20 MiB. For outbound POST/PUT/PATCH requests with bodies up to 20 MiB, the proxy also compares the body digest and individual multipart file-part digests with indexed file digests; only byte-identical uploads can match this way. Text files, extractable PDFs, Word (`.docx`/`.docm`), Excel (`.xlsx`/`.xlsm`), PowerPoint (`.pptx`/`.pptm`), OpenDocument (`.odt`/`.ods`/`.odp`), and ZIP archives are also inspected locally for text. ZIPs can contain supported documents; common Office containers are recognized even if renamed. Archive inspection is limited to 1,000 entries, 20 MiB expanded content, and two nested archive levels. Extracted text can match when at least eight phrase fingerprints overlap; this catches some edited copies but may produce coincidental matches. Older binary Office files (`.doc`/`.xls`/`.ppt`), scanned/image-only documents, and encrypted archive contents are not text-extracted, though byte-identical copies can still match by SHA-256.
- Larger than 20 MiB files are not checked for copies. On Windows, external USB disks that Windows presents as fixed drives may not be discovered by removable-volume monitoring.
- File bytes and supported document text are read locally for hashing and matching. The proxy inspects eligible request text in memory. Raw file text and request bodies are neither written to SQLite nor sent to Ollama.
- SQLite stores fingerprint hashes, file digests, paths, copy relationships, endpoint IP/name mappings, remote indexed-file sizes, event metadata, matched-file paths/counts, model output, and episodes. These hashes, IPs, and paths can still be sensitive; protect the database. There is no automatic purge.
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
