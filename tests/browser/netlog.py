"""Boolean-only leakage checks over browser-observable output.

Nothing here ever prints payloads: checks return booleans and assertions carry
generic messages, so a failing test cannot echo a secret into the log.
"""
from __future__ import annotations

from .cdp import CDPError, Page


def request_urls(page: Page) -> list[str]:
    """Every request URL observed since the tab was created."""
    return [
        params.get("request", {}).get("url", "")
        for method, params in page.conn.events
        if method == "Network.requestWillBeSent"
    ]


def exchanges(page: Page) -> list[tuple[str, str, int]]:
    """(method, url, status) for every request/response pair seen.

    Correlated on requestId; a request without a response (redirect chains
    appear as separate entries) is dropped.
    """
    pending: dict[str, tuple[str, str]] = {}
    out: list[tuple[str, str, int]] = []
    for method, params in page.conn.events:
        if method == "Network.requestWillBeSent":
            request = params.get("request", {})
            pending[params.get("requestId", "")] = (
                request.get("method", ""),
                request.get("url", ""),
            )
        elif method == "Network.responseReceived":
            pair = pending.pop(params.get("requestId", ""), None)
            if pair is not None:
                out.append((pair[0], pair[1], int(params.get("response", {}).get("status", 0))))
    return out


def request_bodies(page: Page, method: str, url_part: str) -> list[str]:
    """POST/PUT/PATCH request bodies observed for a method + URL substring."""
    out: list[str] = []
    for m, params in page.conn.events:
        if m != "Network.requestWillBeSent":
            continue
        request = params.get("request", {})
        if request.get("method") == method and url_part in request.get("url", ""):
            body = request.get("postData")
            if body:
                out.append(str(body))
    return out


def wait_for_exchange(
    page: Page, method: str, url_part: str, *, timeout: float = 15.0
) -> int:
    """Poll until a *new* matching exchange is observed; return its status.

    Correlated calls share a per-connection cursor so each invocation only
    sees traffic after the previous one (matching an old exchange again would
    let a test pass before the request it is meant to prove even fired).
    """
    import time

    conn = page.conn
    cursor = getattr(conn, "_netlog_cursor", 0)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        seen = exchanges(page)
        for index in range(cursor, len(seen)):
            m, url, status = seen[index]
            if m == method and url_part in url:
                conn._netlog_cursor = index + 1
                return status
        cursor = len(seen)
        time.sleep(0.25)
    raise AssertionError(f"no {method} {url_part} exchange observed in browser traffic")


def admin_api_responses(page: Page) -> list[tuple[str, int]]:
    """(url, status) for completed /v1/ responses."""
    out = []
    for method, params in page.conn.events:
        if method != "Network.responseReceived":
            continue
        response = params.get("response", {})
        url = response.get("url", "")
        if "/v1/" in url:
            out.append((url, int(response.get("status", 0))))
    return out


def response_bodies(page: Page, url_substr: str = "/v1/", *, cap: int = 65536) -> list[str]:
    """Response bodies for finished requests (best effort, capped, in-memory)."""
    finished = {
        params.get("requestId")
        for method, params in page.conn.events
        if method == "Network.loadingFinished"
    }
    urls = {}
    for method, params in page.conn.events:
        if method == "Network.responseReceived" and params.get("requestId") in finished:
            urls[params["requestId"]] = params.get("response", {}).get("url", "")
    bodies = []
    for request_id, url in urls.items():
        if url_substr not in url:
            continue
        try:
            result = page.cmd("Network.getResponseBody", {"requestId": request_id})
        except CDPError:
            continue  # body no longer available; absence is not a leak
        body = result.get("body", "")
        if body:
            bodies.append(body[:cap])
    return bodies


def leaked_secret_indexes(page: Page, secrets_to_guard: list[str]) -> list[int]:
    """Indexes (into ``secrets_to_guard``) of any secret visible to the browser."""
    haystacks: list[str] = []
    haystacks.extend(page.console_entries)
    haystacks.extend(request_urls(page))
    haystacks.extend(response_bodies(page))
    return [
        index
        for index, secret in enumerate(secrets_to_guard)
        if secret and any(secret in haystack for haystack in haystacks)
    ]
