# Agentic Real-Time Package Risk Verification — Project Spec

> Give this whole file to GitHub Copilot (Copilot Chat in Agent mode, or paste as context)
> as the brief for building this project. It describes the problem, the architecture,
> the exact tech choices, the repo layout, and a step-by-step build order. Follow the
> order — later steps depend on earlier ones being testable on their own.

## 1. Problem statement

AI coding agents suggest packages from a frozen training cutoff. Two failure modes result:

1. **Staleness** — suggested packages are outdated or deprecated, costing rework.
2. **Supply-chain risk** — suggested packages may be hallucinated (don't exist) or
   compromised *after* the model's cutoff, before any formal CVE/OSV advisory exists.
   Research shows LLMs hallucinate nonexistent package names in roughly 5–20% of coding
   prompts, and ~43% of hallucinated names persist across repeated prompts — making them
   predictable targets for "slopsquatting" (attackers pre-registering the exact names a
   model is likely to hallucinate).

## 2. Refined research gap (what makes this project novel)

Commercial real-time tools already exist (Socket MCP, Snyk MCP) and already hook into
AI coding agents before install. **Do not claim this project is the first real-time
layer** — it isn't. The actual gap this project fills:

- Existing tools lean on **structured advisory feeds** (CVE/OSV/GHSA) and opaque scores.
- There is no open, **multi-agent, explainable** system that fuses:
  - formal vulnerability data (OSV/GHSA/NVD),
  - package freshness/deprecation state, and
  - **informal pre-CVE web signals** (GitHub issues, researcher posts, security blogs)
  into one verdict with a visible reasoning trace, runnable fully locally.
- The measurable contribution is **lead time**: does the informal-signal agent flag a
  compromised package *before* its formal advisory publish date, and by how much?

Keep this framing in the README and in code comments where relevant — it's the thing
an evaluator will ask about.

## 3. System architecture

Five agents, each with a narrow job. Only two of them should involve an LLM call —
the rest are deterministic API wrappers. Do not let the LLM "decide" to call an API;
call APIs in plain Python and only hand the LLM the results to interpret.

| Agent | LLM involved? | Responsibility |
|---|---|---|
| **Resolver** | No | Confirm package exists on PyPI, npm, Go modules, or crates.io; pull available registry metadata. If it doesn't exist at all → short-circuit straight to verdict `blocked` (likely hallucination). |
| **Freshness** | No | Compare suggested version to latest stable; detect deprecated/yanked/archived; propose a current alternative. |
| **Formal Vulnerability** | No | Query OSV.dev and GitHub Security Advisories for the supported package ecosystem. Return matched CVEs/advisories with severity and publish dates. |
| **Informal Signal** | Yes (interpretation only) | Run targeted web searches for the package name + risk terms ("malicious", "backdoor", "compromised", "supply chain", scoped to recent dates). Feed snippets to the LLM to extract: is there credible pre-advisory risk signal, and from when? This is the most novel and most failure-prone agent — budget the most iteration time here. |
| **Verdict Aggregator** | Yes | Take outputs of all four agents above, produce one of `safe | outdated | suspicious | blocked`, a confidence score, and a short reasoning trace citing which agent(s) drove the verdict. Must emit strict JSON — validate and retry on parse failure. |

### Orchestration pattern

Use **AG2** (`pip install ag2` — this is the actively maintained continuation of what
used to be called AutoGen; do **not** install legacy `autogen` or Microsoft's separate
`agent-framework` package, both are different projects now). Wire the agents as a
sequential pipeline (or AG2 `GroupChat` if you want agent-to-agent discussion for the
aggregation step) rather than a free-form conversation — determinism matters more than
flexibility here, since the output feeds an automated verdict.

### Local LLM

Run via **Ollama**, exposing an OpenAI-compatible endpoint at `http://localhost:11434/v1`.
Default model: `qwen3:8b` (good tool-calling/reasoning balance at ~8GB VRAM). If more
VRAM is available, `qwen3:30b-a3b` or newer `qwen3.6`/`qwen3.8` variants reason better
for the aggregation step. Make the model endpoint and name configurable via `.env` —
do not hardcode — so the same code can later point at a cloud model (Anthropic/OpenAI
API) for the evaluation chapter's local-vs-cloud comparison.

### MCP server

Expose the whole pipeline as **one MCP tool**: `verify_package(name, ecosystem, version)`.
Use Python's `mcp` SDK (FastMCP). This lets Claude Code, Cursor, or any MCP-compatible
agent call the verification pipeline automatically before writing an install command —
this is the core "before adoption" demo and should be the headline deliverable.

## 4. Repo layout

```
package-risk-verifier/
├── README.md
├── .env.example
├── requirements.txt
├── pyproject.toml
├── src/
│   ├── data_sources/
│   │   ├── registry.py          # PyPI, npm, Go, and crates.io metadata lookups
│   │   ├── freshness.py         # version/deprecation comparison (deterministic)
│   │   ├── vuln_feeds.py        # OSV.dev + GHSA queries (deterministic)
│   │   └── web_signals.py       # web search wrapper (Tavily/Serper), returns raw snippets
│   ├── agents/
│   │   ├── resolver_agent.py
│   │   ├── freshness_agent.py
│   │   ├── vulnerability_agent.py
│   │   ├── informal_signal_agent.py   # LLM call lives here
│   │   └── verdict_agent.py           # LLM call lives here
│   ├── pipeline.py              # wires agents into one pipeline.run(name, ecosystem, version)
│   ├── schemas.py               # Pydantic models: Verdict, PackageMetadata, SignalResult
│   └── mcp_server.py            # FastMCP server exposing verify_package()
├── tests/
│   ├── test_data_sources.py     # unit tests, no LLM, mock API responses
│   ├── test_pipeline.py
│   └── eval/
│       ├── known_hallucinated.json   # package names known to be LLM-hallucinated
│       ├── known_malicious.json      # real incidents + their advisory publish dates
│       ├── known_safe.json           # popular real packages, expect "safe"
│       └── run_eval.py               # computes precision/recall/FPR + lead-time metric
└── scripts/
    └── demo_cli.py               # simple CLI: python demo_cli.py <pkg> <ecosystem>
```

## 5. Data contracts (define these first, as Pydantic models in `schemas.py`)

```python
class PackageMetadata(BaseModel):
    name: str
    ecosystem: Literal["pypi", "npm", "go", "crates.io"]
    exists: bool
    latest_version: str | None
    requested_version: str | None
    is_deprecated: bool
    publish_date: datetime | None
    maintainer_count: int | None

class VulnFinding(BaseModel):
    source: Literal["osv", "ghsa", "nvd"]
    id: str
    severity: str | None
    published: datetime | None
    summary: str

class SignalResult(BaseModel):
    risk_detected: bool
    confidence: float          # 0-1
    earliest_mention_date: datetime | None
    summary: str
    source_urls: list[str]

class Verdict(BaseModel):
    package: str
    ecosystem: str
    verdict: Literal["safe", "outdated", "suspicious", "blocked"]
    confidence: float
    reasoning: str
    suggested_alternative: str | None
    contributing_agents: list[str]
```

## 6. Build order (do not skip ahead — each phase should be independently testable)

1. **Schemas first.** Write `schemas.py` completely before anything else.
2. **Deterministic data layer.** Implement `registry.py`, `freshness.py`, `vuln_feeds.py`
   as plain functions returning the Pydantic models above. Write unit tests with mocked
   HTTP responses — no live network calls in tests, no LLM involved at all yet.
3. **Web signal fetch (still deterministic).** `web_signals.py` just returns raw search
   results; do not interpret them yet.
4. **Wrap as AG2 agents.** `resolver_agent.py`, `freshness_agent.py`,
   `vulnerability_agent.py` should be thin AG2 tool-registrations around step 2's functions.
5. **Informal Signal Agent.** This is where the LLM call appears for the first time —
   prompt it to classify `web_signals.py` output into a `SignalResult`. Iterate on the
   prompt against real examples (search a known-malicious package from
   `known_malicious.json` and see if it would have been caught pre-advisory).
6. **Verdict Agent.** Prompt the LLM to merge all upstream outputs into a `Verdict`,
   strict JSON only. Validate with Pydantic; on failure, retry once with the parse error
   appended to the prompt.
7. **Pipeline wiring.** `pipeline.py` exposes one function:
   `run(name: str, ecosystem: str, version: str | None) -> Verdict`.
8. **MCP server.** Wrap `pipeline.run` as a FastMCP tool in `mcp_server.py`. Test it from
   Claude Code or Cursor's MCP config pointing at this server.
9. **Evaluation harness.** Build the three JSON test sets and `run_eval.py`. Report
   precision/recall/false-positive rate, and the lead-time metric (informal signal
   flag date vs. formal advisory publish date) for the malicious-package set.
10. **CLI demo + README.** `demo_cli.py` for a quick non-MCP demo path; README documents
    setup, the refined gap statement, architecture diagram, and how to run the eval.

## 7. Constraints for Copilot to respect while generating code

- Use **AG2** (`ag2` package), not legacy `autogen` or Microsoft `agent-framework`.
- Do not let an LLM call external APIs directly as a "tool call" for the deterministic
  agents (Resolver/Freshness/Vulnerability) — those are plain function calls in Python.
  LLM involvement is limited to Informal Signal interpretation and Verdict synthesis.
- All external API calls (supported registries, OSV, GHSA, web search) must be wrapped with
  timeouts and try/except, returning a typed "unavailable" state rather than raising,
  since this will run inside an automated pipeline.
- LLM outputs that are meant to be structured (SignalResult, Verdict) must be requested
  as JSON and validated against the Pydantic schema; never trust raw text.
- Keep the LLM backend configurable via environment variables
  (`LLM_BASE_URL`, `LLM_MODEL`, `LLM_API_KEY`) so swapping Ollama for a cloud API is a
  one-line config change, not a code change.
- Write tests for the deterministic layer with mocked responses — don't make CI depend
  on live third-party APIs.

## 8. Environment variables (`.env.example`)

```
LLM_BASE_URL=http://localhost:11434/v1
LLM_MODEL=qwen3:8b
LLM_API_KEY=ollama
WEB_SEARCH_API_KEY=
WEB_SEARCH_PROVIDER=tavily
```
