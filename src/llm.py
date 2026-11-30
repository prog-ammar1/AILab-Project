import json
import os
from typing import Any

import httpx
from dotenv import load_dotenv

load_dotenv()


def chat_json(system_prompt: str, user_prompt: str,
              retries: int = 1) -> dict[str, Any] | None:
    base_url = os.getenv("LLM_BASE_URL", "http://localhost:11434/v1").rstrip("/")
    model = os.getenv("LLM_MODEL", "qwen3.5:0.8b")
    api_key = os.getenv("LLM_API_KEY", "ollama")

    try:
        with httpx.Client(timeout=60.0) as client:
            for attempt in range(retries + 1):
                response = client.post(
                    f"{base_url}/chat/completions",
                    headers={"Authorization": f"Bearer {api_key}",
                             "Content-Type": "application/json"},
                    json={
                        "model": model,
                        "messages": [
                            {"role": "system", "content": system_prompt},
                            {"role": "user", "content": user_prompt},
                        ],
                        "temperature": 0,
                        "response_format": {"type": "json_object"},
                    },
                )
                response.raise_for_status()
                text = response.json()["choices"][0]["message"]["content"]
                try:
                    start = text.find("{")
                    end = text.rfind("}") + 1
                    if start >= 0 and end > start:
                        return json.loads(text[start:end])
                except json.JSONDecodeError:
                    pass
                user_prompt += "\nYour previous response was not valid JSON. Return only valid JSON."
        return None
    except (httpx.HTTPError, KeyError, ValueError, TimeoutError):
        return None
