"""Focused, no-network tests for the explicit Foundation settings handoff."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

import kanade.companion as companion
from kanade.companion import (
    API_URL_ENV,
    CompanionError,
    IdentityEnvelope,
    _normalize_foundation_service_origin,
    _parse_foundation_companion_settings,
    load_foundation_companion_settings,
)
from kanade.security import identity


def _config(text: str, tmp_path: Path) -> Path:
    path = tmp_path / "sunshine.conf"
    path.write_text(text, encoding="utf-8")
    return path


def test_reads_only_saved_companion_settings_and_sunshine_comments(tmp_path: Path) -> None:
    settings = load_foundation_companion_settings(
        _config(
            "# kanade_enabled = false\n"
            "username = an-unrelated-value\n"
            "password = must-not-escape-this-parser\n"
            "kanade_enabled = yes # saved Core setting\n"
            "kanade_service_url = https://Kanade.Example:8443 # API origin\n"
            "; Sunshine does not treat a semicolon as a comment\n",
            tmp_path,
        )
    )

    assert settings.service_url == "https://kanade.example:8443"
    assert "must-not-escape-this-parser" not in repr(settings)
    assert set(vars(settings)) == {"service_url"}


@pytest.mark.parametrize(
    "text",
    [
        "kanade_service_url = https://kanade.example\n",  # absent enabled -> default off
        "kanade_enabled = false\nkanade_service_url = https://kanade.example\n",
        "kanade_enabled = disabled\nkanade_service_url = https://kanade.example\n",
        "kanade_enabled = true\n",
        "kanade_enabled = true\nkanade_service_url =\n",
    ],
)
def test_missing_or_disabled_settings_refuse(tmp_path: Path, text: str) -> None:
    with pytest.raises(CompanionError):
        load_foundation_companion_settings(_config(text, tmp_path))


@pytest.mark.parametrize(
    "text",
    [
        "kanade_enabled = true\nkanade_enabled = false\nkanade_service_url = https://kanade.example\n",
        "kanade_enabled = true\nkanade_service_url = https://one.example\nkanade_service_url = https://two.example\n",
        "kanade_enabled = true\nkanade_service_url=https://one.example\nkanade_service_url = https://two.example\n",
    ],
)
def test_duplicate_saved_keys_are_ambiguous(tmp_path: Path, text: str) -> None:
    with pytest.raises(CompanionError, match="ambiguous"):
        load_foundation_companion_settings(_config(text, tmp_path))


def test_hash_comment_after_url_requires_a_separator(tmp_path: Path) -> None:
    good = _config(
        "kanade_enabled = true\n"
        "kanade_service_url = https://kanade.example # comment\n",
        tmp_path,
    )
    assert load_foundation_companion_settings(good).service_url == "https://kanade.example"

    bad = _config(
        "kanade_enabled = true\n"
        "kanade_service_url = https://kanade.example#fragment\n",
        tmp_path,
    )
    with pytest.raises(CompanionError, match="ambiguous"):
        load_foundation_companion_settings(bad)


def test_unclosed_non_target_sunshine_list_hides_later_target_keys(
    tmp_path: Path,
) -> None:
    path = _config(
        "other_setting = [\n"
        "kanade_enabled = true\n"
        "kanade_service_url = https://kanade.example\n",
        tmp_path,
    )
    with pytest.raises(CompanionError, match="disabled"):
        load_foundation_companion_settings(path)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("https://kanade.example", "https://kanade.example"),
        ("https://Kanade.Example:8443", "https://kanade.example:8443"),
        ("https://127.0.0.1:1", "https://127.0.0.1:1"),
        ("https://[2001:0db8::1]:65535", "https://[2001:db8::1]:65535"),
        ("https://[::1]", "https://[::1]"),
    ],
)
def test_strict_foundation_https_origin_accepts_supported_authorities(
    raw: str, expected: str
) -> None:
    assert _normalize_foundation_service_origin(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "https://kanade.example/",
        "https://kanade.example/path",
        "https://kanade.example?x=1",
        "https://kanade.example#fragment",
        "https://user:pass@kanade.example",
        "HTTPS://kanade.example",
        " https://kanade.example",
        "https://kanade.example ",
        "https://kanade\u00a0.example",
        "https://kanade.example%2f.evil",
        "https://kanade.example:0",
        "https://kanade.example:65536",
        "https://kanade.example:abc",
        "https://bad_host.example",
        "https://999.0.0.1",
        "https://123",
        "https://1.2",
        "https://1.2.3",
        "https://2001:db8::1",
        "https://[not-ipv6]",
        "https://[fe80::1%25eth0]",
    ],
)
def test_strict_foundation_https_origin_rejects_non_origins(raw: str) -> None:
    with pytest.raises(CompanionError):
        _normalize_foundation_service_origin(raw)


def test_unrelated_secret_values_are_not_saved_in_settings_object() -> None:
    settings = _parse_foundation_companion_settings(
        "kanade_enabled = on\n"
        "private_key = unrelated-sensitive-value\n"
        "kanade_service_url = https://kanade.example\n"
    )
    assert vars(settings) == {"service_url": "https://kanade.example"}
    assert "unrelated-sensitive-value" not in repr(settings)


def test_config_preflight_runs_before_store_or_api_construction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _config(
        "kanade_enabled = false\nkanade_service_url = https://kanade.example\n",
        tmp_path,
    )

    def unexpected(*_args, **_kwargs):
        raise AssertionError("preflight must precede identity and network setup")

    monkeypatch.setattr(companion, "IdentityStore", unexpected)
    monkeypatch.setattr(companion, "KanadeApi", unexpected)
    with pytest.raises(CompanionError, match="disabled"):
        companion.run(foundation_config=path)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"api_url": "https://override.example"},
        {"allow_api_change": True},
    ],
)
def test_foundation_mode_refuses_url_overrides_and_api_change_escape(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kwargs: dict
) -> None:
    path = _config(
        "kanade_enabled = true\nkanade_service_url = https://kanade.example\n",
        tmp_path,
    )
    monkeypatch.delenv(API_URL_ENV, raising=False)
    with pytest.raises(CompanionError):
        companion.run(foundation_config=path, **kwargs)


def test_foundation_mode_refuses_api_url_environment_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _config(
        "kanade_enabled = true\nkanade_service_url = https://kanade.example\n",
        tmp_path,
    )
    monkeypatch.setenv(API_URL_ENV, "https://environment-override.example")
    with pytest.raises(CompanionError, match=API_URL_ENV):
        companion.run(foundation_config=path)


def test_cli_rejects_multiple_config_options_and_explicit_api_url(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _config(
        "kanade_enabled = true\nkanade_service_url = https://kanade.example\n",
        tmp_path,
    )
    called = False

    def fake_run(**_kwargs):
        nonlocal called
        called = True
        return 0

    monkeypatch.setattr(companion, "run", fake_run)
    monkeypatch.delenv(API_URL_ENV, raising=False)
    assert companion.main(["--foundation-config", str(path), "--foundation-config", str(path)]) == 2
    assert companion.main(["--foundation-config", str(path), "--api-url", "https://other.example"]) == 2
    assert not called


def test_standalone_api_url_cli_and_environment_interfaces_remain_compatible(
    monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[dict] = []
    monkeypatch.setattr(companion, "run", lambda **kwargs: calls.append(kwargs) or 0)
    monkeypatch.delenv(API_URL_ENV, raising=False)
    assert companion.main(["--api-url", "https://standalone.example"]) == 0
    assert calls[-1]["api_url"] == "https://standalone.example"
    monkeypatch.setenv(API_URL_ENV, "https://environment.example")
    assert companion.main([]) == 0
    assert calls[-1]["api_url"] == "https://environment.example"


def test_changed_foundation_origin_never_reuses_sealed_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config_path = _config(
        "kanade_enabled = true\nkanade_service_url = https://new-origin.example\n",
        tmp_path,
    )
    public_key, private_key = identity.build_keypair()

    class ExistingIdentityStore:
        def exists(self) -> bool:
            return True

        def load(self) -> IdentityEnvelope:
            return IdentityEnvelope(
                installation_id="22222222-2222-4222-8222-222222222222",
                public_key=public_key,
                private_key=private_key,
                api_base_url="https://old-origin.example",
                created_at=1,
                host_id="11111111-1111-4111-8111-111111111111",
            )

    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(500)

    monkeypatch.delenv(API_URL_ENV, raising=False)
    with pytest.raises(CompanionError, match="different API"):
        companion.run(
            foundation_config=config_path,
            store=ExistingIdentityStore(),
            transport=httpx.MockTransport(handler),
        )
    assert requests == []


@pytest.mark.parametrize('approval', [None, 'http://100.91.3.95:80'])
def test_http_cancel_or_mismatch_never_sends(tmp_path, monkeypatch, approval):
    from unittest.mock import Mock

    origin = 'http://100.91.3.95:51020'
    config = _config(f'kanade_enabled = yes\nkanade_service_url = {origin}\n', tmp_path)
    monkeypatch.delenv(API_URL_ENV, raising=False)
    console = Mock()
    console.read_line.return_value = 'no'
    handler = Mock(side_effect=AssertionError('unexpected request'))
    with pytest.raises(CompanionError, match='consent'):
        companion.run(foundation_config=config, allow_http_origin=approval, console=console,
                      transport=httpx.MockTransport(handler))
    handler.assert_not_called()


def test_host_lab_http_consent_is_external(monkeypatch):
    from kanade import windows_host_lab as lab

    target = 'http://100.91.3.95:51020'
    monkeypatch.delenv(companion.HTTP_ORIGIN_ENV, raising=False)
    with pytest.raises(lab.LabError):
        lab._http_consent(target)
    monkeypatch.setenv(companion.HTTP_ORIGIN_ENV, target)
    assert lab._http_consent(target) == target
    with pytest.raises(lab.LabError):
        lab._http_consent(target + '1')


@pytest.mark.parametrize('saved,target', [('https://example.test', 'http://example.test'),
                                          ('http://example.test', 'https://example.test')])
def test_allow_api_change_never_crosses_scheme(saved, target):
    from unittest.mock import Mock

    handler = Mock(side_effect=AssertionError('unexpected request'))
    store = Mock()
    store.load.return_value.api_base_url = saved
    with pytest.raises(CompanionError, match='cannot change'):
        companion.run(api_url=target, allow_api_change=True, status_only=True, store=store,
                      allow_http_origin=target if target.startswith('http:') else None,
                      transport=httpx.MockTransport(handler))
    handler.assert_not_called()


def test_offline_checker_requires_external_http_consent(monkeypatch):
    from runpy import run_path
    from kanade import windows_host_lab as lab

    check = run_path(str(Path(__file__).resolve().parents[1] / 'scripts/lab/check_inputs.py'))['origin']
    target = 'http://100.91.3.95:51020'
    monkeypatch.delenv(companion.HTTP_ORIGIN_ENV, raising=False)
    check('https://100.91.3.95:51020')
    with pytest.raises(lab.LabError):
        check(target)
    monkeypatch.setenv(companion.HTTP_ORIGIN_ENV, target)
    check(target)
