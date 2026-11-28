import os
from typing import Any

import httpx

REQUEST_TIMEOUT = 12.0


def search_web(name: str, ecosystem: str,
               client: httpx.Client | None = None) -> list[dict[str, Any]]:
    api_key = os.getenv("WEB_SEARCH_API_KEY", "")
    if not api_key:
        return []

    provider = os.getenv("WEB_SEARCH_PROVIDER", "tavily").lower()
    terms = f"{name} package {ecosystem} malicious backdoor compromised supply chain"
    try:
        owned_client = client is None
        http = client or httpx.Client(timeout=REQUEST_TIMEOUT)
        if provider == "serper":
            response = http.post(
                "https://google.serper.dev/search",
                headers={"X-API-KEY": api_key, "Content-Type": "application/json"},
                json={"q": terms, "num": 10},
            )
            response.raise_for_status()
            payload = response.json()
            return [
                {"title": item.get("title", ""), "url": item.get("link", ""),
                 "snippet": item.get("snippet", ""), "date": item.get("date")}
                for item in payload.get("organic", [])
            ]

        response = http.post(
            "https://api.tavily.com/search",
            json={"api_key": api_key, "query": terms, "search_depth": "advanced",
                  "include_answer": False, "max_results": 10},
        )
        response.raise_for_status()
        return [
            {"title": item.get("title", ""), "url": item.get("url", ""),
             "snippet": item.get("content", ""), "date": item.get("published_date")}
            for item in response.json().get("results", [])
        ]
    except (httpx.HTTPError, ValueError, TimeoutError):
        return []
    finally:
        if owned_client:
            http.close()
