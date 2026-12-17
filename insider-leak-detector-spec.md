# Insider Leak Detection Agent Pipeline — Project Spec

## 1. Overview

A local, agent-assisted insider-threat / data-exfiltration detector. It watches file activity (open, rename, move, delete) and outbound network activity (uploads to websites, AI tools, personal cloud storage), correlates the two into "episodes," and uses a small local LLM (via Ollama) as a **constrained triage classifier**, not a freeform autonomous agent.

### Core design philosophy

A 1–2B parameter local model is **not** capable of reliable open-ended multi-step agentic reasoning — it will hallucinate tool calls, break JSON schemas, and lose track of state over long chains. So:

- **Deterministic Python code does all orchestration, correlation, and scoring math.**
- **The LLM is only invoked for narrow, constrained judgment calls** (classification + short justification), with structured output enforced and few-shot examples grounding it.
- **The LLM is given lookup tools rather than trusted to "know" things** — it reasons over retrieved facts (file sensitivity tier, destination risk tier, baseline deviation score), never over raw file content.
- **The LLM never makes the final enforcement decision.** A deterministic rule table does that, using the LLM's output as one input among several. This keeps the system auditable and keeps a misbehaving small model from being a single point of failure.
- If the model's structured output fails to parse, **fall back to a pure rule-based score** instead of blocking the pipeline.

This also makes the system auditable: every alert traces back to a deterministic rule plus a model justification, not an opaque end-to-end decision.

---

## 2. Tech stack

- **Python 3.11+**
- **Ollama**, running a small local model — `qwen2.5:1.5b-instruct` or `llama3.2:1b-instruct`
- **LangChain** (`langchain-ollama` for `ChatOllama`, tool-calling, structured output parsing)
- **watchdog** — filesystem event monitoring
- **mitmproxy** — local intercepting HTTPS proxy for outbound traffic monitoring
- **psutil** — process/connection correlation
- **Pydantic** — event schemas and structured LLM output validation
- **SQLite** — event log + audit trail storage
- **Streamlit** — live dashboard
- A small local embedding model (e.g. via Ollama or `sentence-transformers`) for the RAG explanation step

---

## 3. Project layout

```
insider-leak-detector/
├── README.md
├── requirements.txt
├── config/
│   ├── domains.yaml            # destination risk tiers (sanctioned SaaS / personal cloud / AI tools / unknown)
│   ├── sensitivity_rules.yaml  # path/filename/keyword rules for tagging confidential files
│   └── policy_docs/            # short DLP policy snippets, used for RAG grounding
│
├── sensors/
│   ├── file_watcher.py         # watchdog: create/rename/move/delete events + metadata (hash, size)
│   ├── network_watcher.py      # mitmproxy addon: outbound POSTs, destination host, payload size
│   └── process_monitor.py      # psutil: which process/browser tab made the network call
│
├── core/
│   ├── event_schema.py         # Pydantic models — one normalized schema for all sensor events
│   ├── event_bus.py            # SQLite-backed queue, append-only event log
│   ├── correlator.py           # time-window + filename-fuzzy-match logic → groups raw events into "episodes"
│   └── baseline.py             # per-user behavior stats (typical destinations, typical hours, typical file types)
│
├── agents/
│   ├── tools.py                 # domain_risk_lookup(), sensitivity_lookup(), baseline_deviation() — callable tools
│   ├── triage_agent.py          # LangChain + Ollama small model: episode → risk_tier + justification (structured JSON)
│   ├── explanation_agent.py     # RAG over policy_docs/: writes analyst-readable incident summary, high-risk only
│   └── orchestrator.py          # deterministic pipeline: sensors → correlator → tools → triage_agent → decision
│
├── decision/
│   └── escalation_rules.py      # deterministic thresholds: risk_tier + destination_tier + sensitivity → action
│
├── storage/
│   └── episodes.db              # audit trail: every episode, verdict, justification, timestamp
│
├── eval/
│   ├── scenario_generator.py    # synthetic benign + malicious episode generator
│   ├── scenarios/               # labeled JSON test cases
│   └── run_eval.py              # runs scenarios end-to-end, reports precision/recall/false-positive rate
│
├── dashboard/
│   └── app.py                   # Streamlit live feed: episodes, risk tiers, filters by user/file/destination
│
└── tests/
    └── test_*.py
```

---

## 4. Layer-by-layer spec

### 4.1 Sensors (ground truth collection)

**`file_watcher.py`**
- Uses `watchdog` to monitor target directories.
- Emits normalized events:
  ```json
  {
    "timestamp": "...",
    "action": "created|modified|renamed|moved|deleted",
    "path": "...",
    "old_path": "... (if renamed/moved)",
    "size": 12345,
    "sha256": "..."
  }
  ```

**`network_watcher.py`**
- A `mitmproxy` addon script, run as: `mitmproxy -s sensors/network_watcher.py`
- Logs outbound requests that look like uploads (POST method, multipart content-type, or large body size).
- Emits:
  ```json
  {
    "timestamp": "...",
    "dest_host": "...",
    "size": 12345,
    "content_type": "...",
    "process_hint": "..."
  }
  ```
- Requires installing the mitmproxy root CA locally and setting it as the system/browser proxy. **Only run against your own test machine/browser profile with synthetic data — this intercepts plaintext of all HTTPS traffic on the proxied device.**

**`process_monitor.py`**
- Uses `psutil` to cross-reference the network event's source port/PID with the active process, so each upload event is tagged with *what* initiated it (browser, curl, a script).

### 4.2 Correlator (deterministic — no LLM)

- Groups raw events into an **"episode"**: e.g., a file renamed at T, followed by an upload to an external host at T+90s.
- Logic:
  - Sliding time window (configurable, default 5–10 minutes).
  - Loose filename matching (ignore extensions/renames) to link a touched file to a later upload.
- This step must stay deterministic — temporal correlation is not reliable to delegate to a small LLM.

### 4.3 Context enrichment (deterministic — no LLM)

- **`sensitivity_lookup()`**: tags a file's sensitivity from path/filename rules (`/contracts/`, `confidential_`, `_NDA`) defined in `sensitivity_rules.yaml`, plus optional lightweight regex scanning for PII-like patterns (SSN-like, card-like). **Never sends full file content to the LLM** — only the derived tier.
- **`domain_risk_lookup()`**: checks the destination host against tiers defined in `domains.yaml`:
  - sanctioned SaaS
  - personal cloud storage
  - known AI chat tools / LLM APIs
  - pastebins
  - unknown / newly seen
- **`baseline_deviation()`**: per-user historical stats (usual destinations, usual hours, usual file types), flags anomalies via a simple z-score — not ML.

### 4.4 Agent reasoning layer (Ollama + LangChain)

**Triage Agent** (`triage_agent.py`) — the main "agent":
- Input: a condensed JSON episode (file sensitivity tier, destination tier, baseline deviation score, time, process) — **never raw file content.**
- Output: forced structured JSON via LangChain structured output parsing with Ollama's `format: json`:
  ```json
  {
    "risk_tier": "low|medium|high",
    "justification": "short string"
  }
  ```
- Prompted with 4–6 few-shot examples covering the main patterns:
  - confidential file renamed then uploaded to a known AI tool → high
  - routine file saved to sanctioned SaaS → low
  - unusual-hours upload of a moderately sensitive file to an unknown destination → medium
- Given **tools**, not asked to reason from memory: calls `domain_risk_lookup()` and `sensitivity_lookup()` itself via LangChain tool-calling, so its verdict is grounded in retrieved facts.
- **Fallback**: if structured JSON output fails to parse (expect this to happen sometimes at 1–2B scale), fall back to a pure rule-based score computed directly from the tool outputs — never let a parsing failure block the pipeline.

**Explanation Agent** (`explanation_agent.py`) — only invoked for medium/high verdicts:
- RAG over `config/policy_docs/` (short markdown snippets describing what counts as confidential, which destinations are banned) using a small local embedding model.
- Produces the human-readable alert text an analyst reads, grounded in retrieved policy text rather than invented policy.

**Orchestrator** (`orchestrator.py`):
- Deterministic pipeline wiring: sensors → event bus → correlator → context enrichment → triage agent → escalation rules → storage → dashboard feed.

### 4.5 Escalation decision (deterministic — no LLM)

- `escalation_rules.py`: a plain lookup table combining `risk_tier × destination_tier × sensitivity_tier → action`:
  - log only
  - notify analyst
  - flag for review
- The LLM never makes the final enforcement decision — it only informs the deterministic rule.

### 4.6 Audit trail

- Every episode, every tool lookup, the model's raw output, and the final action are logged to `storage/episodes.db` (SQLite).
- This is the evidence-quality audit trail that current shadow-AI tooling is widely reported to lack.

### 4.7 Evaluation harness

- `scenario_generator.py` creates labeled synthetic episodes:
  - benign renames
  - benign uploads to sanctioned tools
  - suspicious rename+exfil chains
  - uploads to AI-tool domains
- `run_eval.py` runs all scenarios end-to-end and reports precision/recall/false-positive rate — this is what makes it a real evaluated project instead of an anecdotal demo.

### 4.8 Dashboard

- `dashboard/app.py`: Streamlit app reading `episodes.db`.
- Live feed filterable by user, file, destination tier, risk tier.
- Should be demoable even before the agent logic is fully tuned.

---

## 5. Build order (for a one-day build)

1. `core/event_schema.py` — Pydantic models for all event types first; everything else depends on this.
2. `sensors/file_watcher.py` — get real file events flowing into a local JSON/SQLite log.
3. `sensors/network_watcher.py` — set up mitmproxy, trust the CA, confirm upload events log correctly.
4. `core/correlator.py` — join file + network events into episodes by time window.
5. `agents/tools.py` + `config/domains.yaml` + `config/sensitivity_rules.yaml` — deterministic lookups.
6. `agents/triage_agent.py` — wire up Ollama + LangChain, few-shot prompt, structured output + fallback.
7. `decision/escalation_rules.py` — the final lookup table.
8. `eval/scenario_generator.py` + `eval/run_eval.py` — generate synthetic test cases, measure precision/recall.
9. `dashboard/app.py` — Streamlit feed, wire last for the demo.
10. `agents/explanation_agent.py` — RAG explanation layer, only if time remains; it's the least essential piece for a working demo.

---

## 6. Practical notes

- Good Ollama model candidates: `qwen2.5:1.5b-instruct` or `llama3.2:1b-instruct` — both follow structured-output instructions reasonably well at this size.
- Use `langchain-ollama`'s `ChatOllama` with `format="json"` and a Pydantic schema via `with_structured_output` where supported, or a manual `PydanticOutputParser` with retry-on-failure otherwise.
- Keep every LLM prompt short and single-purpose. Never ask the small model to do multi-step planning in one call — let `orchestrator.py` handle sequencing in plain Python.
- Never send raw file content to the LLM — only derived tags/tiers.
- mitmproxy traffic interception requires installing a CA certificate; only run it on your own test device/browser profile with synthetic data, never on real user traffic without consent.
- Natural "phase 2" extension beyond one day: fine-tune a small LoRA adapter on `scenario_generator.py` output to sharpen the triage classification — realistic at this scale because the task is narrow classification, not general reasoning.
