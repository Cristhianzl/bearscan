import httpx

PROPS_TIMEOUT_S = 5.0
# Route triage chunks reach ~15k tokens and deep-analysis units ~11k, plus room for reasoning and the answer.
RECOMMENDED_CONTEXT = 32_768


def server_context(base_url: str, transport: httpx.BaseTransport | None = None) -> int | None:
    """Return the context window a llama.cpp server gives each request, or None when it does not say."""
    root = base_url.rstrip("/").removesuffix("/v1")
    try:
        with httpx.Client(timeout=PROPS_TIMEOUT_S, transport=transport) as client:
            payload = client.get(f"{root}/props").json()
    except (httpx.HTTPError, ValueError):
        return None
    settings = payload.get("default_generation_settings") if isinstance(payload, dict) else None
    n_ctx = settings.get("n_ctx") if isinstance(settings, dict) else None
    return n_ctx if isinstance(n_ctx, int) and n_ctx > 0 else None
