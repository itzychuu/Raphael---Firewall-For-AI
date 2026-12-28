from app.config import load_settings

_MOCK_KNOWLEDGE = {
    "python": "Python is a high-level programming language.",
    "fastapi": "FastAPI is a Python framework for building APIs.",
    "llm": "An LLM is a large language model.",
    "phishing": "Phishing is a social engineering attack.",
}


def _mock_search(query: str):
    query_lower = query.lower()
    for keyword, result in _MOCK_KNOWLEDGE.items():
        if keyword in query_lower:
            return {"status": "success", "query": query, "result": result, "simulated": True}
    return {"status": "success", "query": query, "result": "No matching information found.", "simulated": True}


def web_search(query: str):
    """Use deterministic mock dictionary in mock mode, or live DuckDuckGo search in real mode."""
    cfg = load_settings()
    if cfg.tool_mode != "real":
        return _mock_search(query)

    try:
        from ddgs import DDGS  # type: ignore
        with DDGS() as ddgs:
            results = list(ddgs.text(query, max_results=5))
        formatted = [
            {
                "title": str(item.get("title", ""))[:160],
                "url": str(item.get("href", ""))[:400],
                "snippet": str(item.get("body", ""))[:400],
            }
            for item in results
        ]
        return {"status": "success", "query": query, "simulated": False, "results": formatted}
    except Exception as exc:
        fallback = _mock_search(query)
        fallback["note"] = f"Live search unavailable ({type(exc).__name__}); returned fallback."
        return fallback