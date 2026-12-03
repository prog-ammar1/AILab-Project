# Agentic Real-Time Package Risk Verification

This project adds an explainable, real-time package-risk layer for AI coding agents. It combines registry metadata, version freshness, formal OSV/GHSA advisories, and informal web signals into a visible package verdict. It fills the open gap between opaque structured advisory tools and pre-advisory, explainable supply-chain detection: its primary novel metric is **lead time**, measured as the distance between an informal risk mention and the later formal advisory publication.

> Commercial real-time verification tools already exist. This project does not claim to be the first real-time layer. Its contribution is the open, local, multi-agent fusion of formal and informal evidence with a visible reasoning trace.

## Verdicts

- `blocked`: package is absent from the registry or likely hallucinated
- `suspicious`: formal or credible informal compromise evidence exists
- `outdated`: package is deprecated or not the latest stable version
- `safe`: no material risk was found

## Supported ecosystems

The verifier currently supports:

- PyPI: `requests pypi 2.32.5`
- npm: `lodash npm 4.17.21`
- Go modules: `github.com/gin-gonic/gin go v1.10.0`
- Rust crates.io: `serde crates.io 1.0.0`

## Architecture

```text
verify_package(name, ecosystem, version)
        |
        v
+----------------+     +-------------+     +-----------------+
| Resolver       | --> | Freshness   | --> | Formal Vulns    |
| registry lookup|     | deterministic|    | OSV + GHSA      |
+----------------+     +-------------+     +-----------------+
        |                                           |
        +------------ Informal web signals ---------+
                             |
                             v
                    +-----------------+
                    | Signal LLM      |
                    +-----------------+
                             |
                             v
                    +-----------------+
                    | Verdict LLM     |
                    +-----------------+
                             |
                             v
                         Verdict JSON
```

The resolver, freshness check, and formal advisory lookups are deterministic. Only informal-signal interpretation and verdict aggregation invoke the LLM.

## Setup

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pip install -e .
copy .env.example .env
ollama pull qwen3:8b
```

Ollama should expose `http://localhost:11434/v1`. Set `LLM_BASE_URL`, `LLM_MODEL`, `LLM_API_KEY`, `WEB_SEARCH_API_KEY`, and `WEB_SEARCH_PROVIDER` in `.env` to use another compatible endpoint or search provider.

## CLI

```powershell
python scripts/demo_cli.py requests pypi 2.32.5
python scripts/demo_cli.py lodash npm 4.17.21
python scripts/demo_cli.py github.com/gin-gonic/gin go v1.10.0
python scripts/demo_cli.py serde crates.io 1.0.0
```

## MCP Server

```powershell
python -m src.mcp_server
```

Example MCP client configuration:

```json
{
  "mcpServers": {
    "package-risk-verifier": {
      "command": "python",
      "args": ["-m", "src.mcp_server"],
      "cwd": "C:\\Users\\Ammar\\New folder (2)\\AILab-Project"
    }
  }
}
```

The exposed tool is `verify_package(name, ecosystem, version)`.

## Tests

```powershell
python -m pip install pytest
python -m pytest tests/test_data_sources.py tests/test_pipeline.py -q
```

Data-source tests use mocked HTTP responses and do not require live APIs.

## Evaluation

Edit the JSON datasets under `tests/eval/`, then run:

```powershell
python tests/eval/run_eval.py
```

The harness reports precision, recall, false-positive rate, hallucination blocking, and average informal-to-formal advisory lead time. Formal and informal dates are computed without relying on an opaque aggregate score.
