"""Keep the checked-in ICE contract in sync without contacting a provider."""

import json
from pathlib import Path

from kanade.main import app


def test_published_contract_matches_registered_routes():
    path = Path(__file__).resolve().parents[1] / "contracts" / "openapi.json"
    published = json.loads(path.read_text(encoding="utf-8"))
    assert published == app.openapi()
