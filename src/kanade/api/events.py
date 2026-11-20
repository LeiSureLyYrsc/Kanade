"""M1 notification feed. REST snapshots, not event delivery, are authoritative."""
import asyncio
import time

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from kanade.api.auth import authenticate_device
from kanade.persistence.db import engine
from kanade.persistence.pairing import OutboxEvent

router = APIRouter()


def _snapshot(token: str):
    now = int(time.time())
    with Session(engine()) as db:
        principal = authenticate_device(db, token)
        if principal is None:
            return None
        events = db.scalars(select(OutboxEvent).where(
            OutboxEvent.installation_id == principal.installation.id,
            OutboxEvent.expires_at > now,
        ).order_by(OutboxEvent.created_at.desc(), OutboxEvent.id.desc()).limit(101)).all()
        return [dict(event_id=e.id, type=e.type, object_id=e.object_id,
                     session_id=e.object_id if e.type.startswith("session.") else None,
                     expires_at=e.expires_at) for e in reversed(events)]


@router.websocket("/events")
async def events(ws: WebSocket):
    scheme, _, token = ws.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not token or ws.query_params:
        await ws.close(code=1008)
        return
    rows = await run_in_threadpool(_snapshot, token)
    if rows is None:
        await ws.close(code=1008)
        return
    await ws.accept()
    seq = 0
    seen = set()
    try:
        while True:
            if len(rows) > 100:
                await ws.send_json({"type": "snapshot.required", "seq": seq})
                await ws.close(code=1013)
                return
            for event in rows:
                if event["event_id"] not in seen:
                    seq += 1
                    await ws.send_json({**event, "seq": seq})
            seen = {e["event_id"] for e in rows}
            # Native WebSocket ping/pong handles transport liveness. M1 uses REST
            # for device heartbeat and signed decisions; no inbound data frames.
            try:
                msg = await asyncio.wait_for(ws.receive(), timeout=2)
            except TimeoutError:
                pass
            else:
                if msg["type"] != "websocket.disconnect":
                    await ws.close(code=1008)
                return
            rows = await run_in_threadpool(_snapshot, token)
            if rows is None:
                await ws.close(code=1008)
                return
    except WebSocketDisconnect:
        return
