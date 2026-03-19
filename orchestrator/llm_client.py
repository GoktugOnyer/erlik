from __future__ import annotations

import asyncio
import httpx
import json
import re

OLLAMA_BASE = "http://localhost:11434"
PREFERRED_MODEL = "qwen2.5-coder:7b-instruct-q4_K_M"

# Thesis experiment model families (RQ2: fine-tuning, RQ3: model size/pretraining)
EXPERIMENT_MODELS = {
    "qwen2.5-coder-7b": "qwen2.5-coder:7b-instruct-q4_K_M",
    "qwen2.5-coder-14b": "qwen2.5-coder:14b-instruct-q4_K_M",
    "qwen2.5-coder-32b": "qwen2.5-coder:32b-instruct-q4_K_M",
    "qwen3.5-baseline": "qwen3.5:latest",
}


async def list_models() -> list[str]:
    """Fetch available models from Ollama."""
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(f"{OLLAMA_BASE}/api/tags")
            resp.raise_for_status()
            return [m["name"] for m in resp.json().get("models", [])]
    except Exception:
        return []


async def get_default_model() -> str:
    """Return the best default: preferred model if available, else first installed model."""
    models = await list_models()
    if not models:
        return PREFERRED_MODEL
    # Exact match
    if PREFERRED_MODEL in models:
        return PREFERRED_MODEL
    # Prefix match (e.g. "qwen2.5-coder" matches "qwen2.5-coder:7b-instruct-q4_K_M")
    prefix = PREFERRED_MODEL.split(":")[0]
    for m in models:
        if m.startswith(prefix):
            return m
    # Fallback to first available model
    return models[0]


async def chat(messages: list[dict], model: str | None = None,
               max_retries: int = 3, json_mode: bool = False) -> str:
    """Call Ollama chat API with exponential backoff retry on transient failures.

    Args:
        messages: Chat message history
        model: Ollama model name (default: PREFERRED_MODEL)
        max_retries: Number of retry attempts for transient errors
        json_mode: When True, uses Ollama's constrained decoding (format="json")
                   to guarantee valid JSON output via grammar-constrained sampling.
                   This is the "structured output" described in the thesis methodology.

    Retries on timeout and connection errors with escalating timeouts:
    attempt 1: 120s, attempt 2: 180s, attempt 3: 240s
    Non-retryable errors (4xx, parse errors) fail immediately.
    """
    use_model = model or PREFERRED_MODEL
    last_error = None

    payload = {
        "model": use_model,
        "messages": messages,
        "stream": False,
    }
    if json_mode:
        payload["format"] = "json"

    for attempt in range(max_retries):
        timeout = 120.0 + (attempt * 60.0)  # 120s, 180s, 240s
        try:
            async with httpx.AsyncClient(timeout=timeout) as client:
                resp = await client.post(
                    f"{OLLAMA_BASE}/api/chat",
                    json=payload,
                )
                resp.raise_for_status()
                return resp.json()["message"]["content"]
        except (httpx.TimeoutException, httpx.ConnectError) as e:
            last_error = e
            if attempt < max_retries - 1:
                wait_time = 2 ** attempt  # 1s, 2s backoff
                await asyncio.sleep(wait_time)
                continue
            raise
        except Exception:
            raise  # Non-retryable errors fail immediately

    raise last_error


async def chat_json(messages: list[dict], model: str | None = None) -> dict | None:
    """Call Ollama with JSON-constrained output (format='json').

    Uses constrained decoding to guarantee valid JSON output.
    Falls back to regex extraction only if constrained decoding
    fails unexpectedly (should not happen with format='json').
    """
    content = await chat(messages, model=model, json_mode=True)
    try:
        return json.loads(content)
    except json.JSONDecodeError:
        pass
    # Safety fallback: extract JSON from markdown code blocks
    # (should not be needed with format="json", kept for robustness)
    match = re.search(r"```(?:json)?\s*\n?(.*?)\n?```", content, re.DOTALL)
    if match:
        try:
            return json.loads(match.group(1))
        except json.JSONDecodeError:
            pass
    return None


async def health_check() -> dict:
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(f"{OLLAMA_BASE}/api/tags")
            resp.raise_for_status()
            models = [m["name"] for m in resp.json().get("models", [])]
            default = await get_default_model()
            return {
                "ollama": "connected",
                "models": models,
                "target_model": default,
                "model_available": len(models) > 0,
            }
    except Exception as e:
        return {"ollama": "disconnected", "error": str(e)}
