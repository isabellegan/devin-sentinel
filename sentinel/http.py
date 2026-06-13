"""Shared async HTTP with retry/backoff — the only way the service talks to the world."""
import asyncio
import random

import httpx

_client: httpx.AsyncClient | None = None

RETRYABLE = {429, 500, 502, 503, 504}


def client() -> httpx.AsyncClient:
    global _client
    if _client is None:
        _client = httpx.AsyncClient(timeout=60)
    return _client


async def close():
    global _client
    if _client is not None:
        await _client.aclose()
        _client = None


async def request(method: str, url: str, *, retries: int = 3,
                  raise_for_status: bool = True, **kw) -> httpx.Response:
    last_exc: Exception | None = None
    for attempt in range(retries + 1):
        try:
            r = await client().request(method, url, **kw)
            if r.status_code in RETRYABLE and attempt < retries:
                raise httpx.HTTPStatusError("retryable", request=r.request, response=r)
            if raise_for_status:
                r.raise_for_status()
            return r
        except (httpx.TransportError, httpx.HTTPStatusError) as e:
            last_exc = e
            if attempt == retries or (
                isinstance(e, httpx.HTTPStatusError)
                and e.response.status_code not in RETRYABLE
            ):
                raise
            await asyncio.sleep((2 ** attempt) + random.random())
    raise last_exc  # pragma: no cover
