import time
import uuid

import pytest
from starlette.websockets import WebSocketDisconnect

from kanade.persistence.pairing import OutboxEvent
from tests.pair_helpers import device_auth, new_installation, new_user


def test_event_delivery_is_installation_scoped_and_excludes_secrets(client, db):
    owner = new_user(db, "events@test.invalid")
    first, _ = new_installation(db, owner, "client", "one")
    second, _ = new_installation(db, owner, "client", "two")
    now = int(time.time())
    ids = [str(uuid.uuid4()) for _ in range(3)]
    for event_id, target, expires in zip(ids, (first, second, first), (now + 120, now + 120, now - 1)):
        db.add(OutboxEvent(id=event_id, type="grant.revoked", installation_id=target.id,
                           object_id=str(uuid.uuid4()), created_at=now, expires_at=expires,
                           payload={"never_forward": "private"}))
    db.commit()
    with client.websocket_connect("/v1/events", headers=device_auth(db, owner, first)) as ws:
        event = ws.receive_json()
        assert event["event_id"] == ids[0]
        assert "payload" not in event and "private" not in str(event)
        ws.send_text("not an M1 notification")
        with pytest.raises(WebSocketDisconnect) as closed:
            ws.receive_json()
        assert closed.value.code == 1008

    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/v1/events?token=not-a-credential"):
            pytest.fail("query credentials must not authorize a websocket")
