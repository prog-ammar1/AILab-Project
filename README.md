# Insider Leak Detection MVP

A local, metadata-only prototype for correlating filesystem changes with likely outbound uploads. Python performs correlation, enrichment, and escalation deterministically. Ollama is an optional triage aid; it receives only derived tiers, scores, and file-action labels, never paths, filenames, file contents, or request bodies.

## Requirements

- Python 3.11+
- Ollama running locally with `qwen2.5:1.5b` available
- Install Python dependencies with `python -m pip install -r requirements.txt`

The file watcher reports create, modify, move, and delete events. It does **not** observe file opens or reads. Network-to-file relationships are time-window correlations, not proof that a particular file was uploaded. Process and browser-tab attribution are not implemented.

## Run

Start a file watcher for a test directory:

```powershell
python -m sensors.file_watcher "C:\path\to\synthetic-test-data"
```

In a second terminal, start the processor. It handles queued network events without blocking the proxy sensor, and waits five seconds before processing to allow filesystem events to arrive:

```powershell
python -m core.worker
```

By default the worker calls the local `qwen2.5:1.5b` model. Use `--no-model` to run deterministic triage only. The default local database is `storage\episodes.db`. To review it:

```powershell
python -m streamlit run dashboard\app.py
```

Run the unit tests and synthetic evaluation:

```powershell
python -m pytest
python -m eval.run_eval
```

Set `INSIDER_DB_PATH` to use a different local database for all components. `INSIDER_UPLOAD_THRESHOLD_BYTES` changes the network addon's large-request threshold (default 1 MiB).

## Optional network sensor

The mitmproxy addon is not installed by the default requirements. For a test machine/profile you own and have explicitly configured, install mitmproxy separately, set `INSIDER_DB_PATH` if needed, and run:

```powershell
mitmproxy -s sensors\network_watcher.py
```

Configure the proxy and trust its CA only for an isolated test profile with synthetic data. This addon does not configure either automatically. It records destination, content type, and declared content length only; it does not persist request bodies. It considers multipart POSTs and requests with a declared body at/above the configured threshold as upload candidates. HTTPS interception may expose traffic to the proxy process; do not use it with real user traffic.

## Privacy and limitations

- Events and episodes remain in a local SQLite database. Paths, destination hosts, and process hints can be sensitive; protect the database. There is no automatic purge; to remove all records, stop the components and remove the database file.
- The database rejects updates and deletes to the audit tables. This is an application-level guard, not tamper-proof storage.
- The monitor does not block traffic or enforce policy.
- Without a prior baseline, deviation is reported as unavailable rather than anomalous.
- Each episode records temporal-correlation evidence. Lack of filename visibility means correlation may be coincidental.
- Ollama failures or invalid structured output are recorded and use the deterministic fallback.

