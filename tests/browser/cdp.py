"""Minimal synchronous Chrome DevTools Protocol client.

Uses only the already-installed ``websockets`` sync client.  One :class:`Connection`
per browser process; :class:`Page` wraps a flattened target session.  All CDP
events are retained in a bounded in-memory list so tests can make boolean
leakage assertions over console output and network traffic without printing
payloads.
"""
from __future__ import annotations

import base64
import itertools
import json
import queue
import threading
from pathlib import Path
from typing import Any, Callable

import websockets.sync.client as ws_client


class CDPError(RuntimeError):
    pass


class Connection:
    """Browser-level CDP websocket with a background receiver thread."""

    def __init__(self, websocket_url: str, *, event_capacity: int = 8000):
        # The sync client sends no Origin header by default, so Edge accepts
        # the DevTools socket without --remote-allow-origins.  open_timeout
        # bounds the handshake; every reply wait is bounded in cmd().
        self.ws = ws_client.connect(
            websocket_url,
            max_size=64 * 1024 * 1024,
            close_timeout=5,
            open_timeout=15,
            legacy=True,
        )
        self._counter = itertools.count(1)
        self._send_lock = threading.Lock()
        self._pending: dict[int, queue.Queue] = {}
        self._closed = threading.Event()
        # Bounded event log: (method, params).  Never printed by the harness.
        self._event_capacity = event_capacity
        self.events: list[tuple[str, dict]] = []
        self._subscribers: list[Callable[[str, dict], None]] = []
        self._rx = threading.Thread(target=self._recv_loop, daemon=True, name="cdp-rx")
        self._rx.start()

    # ------------------------------------------------------------------ #
    # receiver
    # ------------------------------------------------------------------ #

    def _recv_loop(self) -> None:
        try:
            for raw in self.ws:
                msg = json.loads(raw)
                if "id" in msg:
                    pending = self._pending.pop(msg["id"], None)
                    if pending is not None:
                        pending.put(msg)
                    continue
                method = msg.get("method", "")
                params = msg.get("params", {})
                self.events.append((method, params))
                if len(self.events) > self._event_capacity:
                    del self.events[: self._event_capacity // 2]
                for callback in list(self._subscribers):
                    try:
                        callback(method, params)
                    except Exception:
                        pass  # subscribers must never kill the receiver
        except Exception:
            pass
        finally:
            self._closed.set()
            for pending in self._pending.values():
                pending.put(None)
            self._pending.clear()

    # ------------------------------------------------------------------ #
    # API
    # ------------------------------------------------------------------ #

    def subscribe(self, callback: Callable[[str, dict], None]) -> None:
        self._subscribers.append(callback)

    def cmd(self, method: str, params: dict | None = None, *, session: str | None = None,
            timeout: float = 30.0) -> dict:
        if self._closed.is_set():
            raise CDPError("CDP connection is closed")
        mid = next(self._counter)
        pending: queue.Queue = queue.Queue(maxsize=1)
        self._pending[mid] = pending
        payload: dict[str, Any] = {"id": mid, "method": method, "params": params or {}}
        if session is not None:
            payload["sessionId"] = session
        with self._send_lock:
            self.ws.send(json.dumps(payload))
        try:
            msg = pending.get(timeout=timeout)
        except queue.Empty:
            self._pending.pop(mid, None)
            raise CDPError(f"{method}: no CDP reply within {timeout}s") from None
        if msg is None:
            raise CDPError(f"{method}: connection closed while waiting for a reply")
        if "error" in msg:
            raise CDPError(f"{method}: CDP error {msg['error']}")
        return msg.get("result", {})

    def close(self) -> None:
        try:
            self.ws.close()
        except Exception:
            pass


class Page:
    """A flattened CDP session bound to one browser target (tab)."""

    def __init__(self, conn: Connection, session_id: str, target_id: str):
        self.conn = conn
        self.session_id = session_id
        self.target_id = target_id
        # Filled by NetworkRecorder / dialog handling helpers.
        self.console_entries: list[str] = []

    @classmethod
    def create(cls, conn: Connection, url: str = "about:blank") -> "Page":
        target_id = conn.cmd("Target.createTarget", {"url": "about:blank"})["targetId"]
        session_id = conn.cmd(
            "Target.attachToTarget", {"targetId": target_id, "flatten": True}
        )["sessionId"]
        page = cls(conn, session_id, target_id)
        for domain in ("Page", "Runtime", "Network", "Log"):
            page.cmd(f"{domain}.enable")
        page._wire_collection()
        return page

    # ------------------------------------------------------------------ #

    def _wire_collection(self) -> None:
        def _collect(method: str, params: dict) -> None:
            if method == "Runtime.consoleAPICalled":
                parts = []
                for arg in params.get("args", []):
                    value = arg.get("value", arg.get("description", ""))
                    parts.append(value if isinstance(value, str) else json.dumps(value))
                text = " ".join(parts)
                if text:
                    self.console_entries.append(text[:4096])
            elif method == "Log.entryAdded":
                text = str(params.get("entry", {}).get("text", ""))
                if text:
                    self.console_entries.append(text[:4096])
            elif method == "Page.javascriptDialogOpening":
                # Node deletion asks via window.confirm; the tests always
                # confirm.  Handle from a helper thread: the receiver loop
                # must stay free to deliver the command's own reply.
                threading.Thread(
                    target=self._accept_dialog, daemon=True, name="cdp-dialog"
                ).start()

        self.conn.subscribe(_collect)

    def _accept_dialog(self) -> None:
        try:
            self.cmd("Page.handleJavaScriptDialog", {"accept": True})
        except CDPError:
            pass

    def cmd(self, method: str, params: dict | None = None, *, timeout: float = 30.0) -> dict:
        return self.conn.cmd(method, params, session=self.session_id, timeout=timeout)

    # ------------------------------------------------------------------ #
    # navigation / evaluation
    # ------------------------------------------------------------------ #

    def navigate(self, url: str, *, timeout: float = 20.0) -> None:
        self.cmd("Page.navigate", {"url": url}, timeout=timeout)
        self.wait_for("document.readyState === 'complete'", timeout=timeout)

    def eval(self, expression: str, *, await_promise: bool = False, timeout: float = 30.0) -> Any:
        result = self.cmd(
            "Runtime.evaluate",
            {"expression": expression, "returnByValue": True, "awaitPromise": await_promise},
            timeout=timeout,
        )
        if result.get("exceptionDetails"):
            raise CDPError("page JavaScript raised an exception")
        return result.get("result", {}).get("value")

    def wait_for(self, predicate_js: str, *, timeout: float = 15.0, poll: float = 0.25) -> None:
        """Poll ``predicate_js`` (must be a boolean expression) until truthy."""
        import time

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.eval(f"!!({predicate_js})"):
                return
            time.sleep(poll)
        raise CDPError("timed out waiting for a page condition")

    # ------------------------------------------------------------------ #
    # cookies / dialogs / screenshots
    # ------------------------------------------------------------------ #

    def cookies_for(self, url: str) -> list[dict]:
        return self.cmd("Network.getCookies", {"urls": [url]}).get("cookies", [])

    def accept_pending_dialog(self) -> bool:
        """Accept one pending JS dialog, if any.  Returns True when handled."""
        for method, _params in self.conn.events[-40:]:
            if method == "Page.javascriptDialogOpening":
                try:
                    self.cmd("Page.handleJavaScriptDialog", {"accept": True})
                except CDPError:
                    pass
                return True
        return False

    def wait_dialog_and_accept(self, *, timeout: float = 5.0) -> bool:
        import time

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.accept_pending_dialog():
                return True
            time.sleep(0.1)
        return False

    def screenshot(self, path: Path) -> None:
        data = self.cmd("Page.captureScreenshot", {"format": "png"}, timeout=30.0)["data"]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(base64.b64decode(data))

    def close(self) -> None:
        try:
            self.conn.cmd("Target.closeTarget", {"targetId": self.target_id})
        except CDPError:
            pass
