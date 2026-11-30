"""DOM interaction helpers for the landed admin console.

The page-side helper library is injected once; Python wrappers drive it through
``Runtime.evaluate`` with ``returnByValue`` so no DOM handles escape into the
test process.  Selectors match the real markup in ``src/kanade/web/``
(``login.html`` / ``admin.html``) -- if the UI is renamed, adjust
:data:`SELECTORS` / :data:`TEXT` only.
"""
from __future__ import annotations

from typing import Any, Iterable

from .cdp import Page

# --------------------------------------------------------------------------- #
# Injected page-side helper library
# --------------------------------------------------------------------------- #

_JS_LIB = r"""
window.__kt = (function () {
  function vis(el) {
    return !!(el && (el.offsetWidth || el.offsetHeight || el.getClientRects().length));
  }
  function desc(el) {
    return {
      tag: el.tagName, id: el.id || '',
      name: el.getAttribute('name') || '',
      text: (el.textContent || '').trim().slice(0, 120),
    };
  }
  function find(sels) {
    for (const s of sels) {
      const el = document.querySelector(s);
      if (el && vis(el)) return desc(el);
    }
    return null;
  }
  function setVal(el, value) {
    el.focus();
    if (el.tagName === 'SELECT') {
      el.value = String(value);
    } else if (el.type === 'checkbox' || el.type === 'radio') {
      el.checked = (value === true || value === 'true' || value === '1' || value === 1);
    } else {
      el.value = String(value);
    }
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  }
  function fill(sels, value) {
    for (const s of sels) {
      const el = document.querySelector(s);
      if (el && vis(el)) { setVal(el, value); return desc(el); }
    }
    return null;
  }
  function clickSels(sels) {
    for (const s of sels) {
      const el = document.querySelector(s);
      if (el && vis(el)) { el.click(); return desc(el); }
    }
    return null;
  }
  var CLICKABLE = 'button, a, input[type=submit], input[type=button], [role=button]';
  function clickText(kws, scopeSel) {
    var root = scopeSel ? document.querySelector(scopeSel) : document;
    if (!root) return null;
    var els = Array.from(root.querySelectorAll(CLICKABLE));
    for (var i = 0; i < els.length; i++) {
      var el = els[i];
      if (!vis(el)) continue;
      var t = ((el.textContent || '') + ' ' + (el.value || '') + ' '
        + (el.getAttribute('aria-label') || '')).toLowerCase();
      if (kws.some(function (k) { return t.indexOf(k) !== -1; })) {
        el.click(); return desc(el);
      }
    }
    return null;
  }
  function rowClick(marker, kws) {
    var rows = Array.from(document.querySelectorAll('#nodes-body tr, tr, li'));
    for (var i = 0; i < rows.length; i++) {
      var row = rows[i];
      if ((row.textContent || '').indexOf(marker) === -1) continue;
      var el = Array.from(row.querySelectorAll(CLICKABLE)).find(function (b) {
        var t = ((b.textContent || '') + ' ' + (b.value || '')).toLowerCase();
        return vis(b) && kws.some(function (k) { return t.indexOf(k) !== -1; });
      });
      if (el) { el.click(); return desc(el); }
    }
    return null;
  }
  function bodyHas(kws) {
    var t = (document.body ? document.body.innerText : '').toLowerCase();
    return kws.filter(function (k) { return t.indexOf(k.toLowerCase()) !== -1; });
  }
  return { find, fill, clickSels, clickText, rowClick, bodyHas, url: function () { return location.href; } };
})();
true;
"""


def inject_helpers(page: Page) -> None:
    page.eval(_JS_LIB)


# --------------------------------------------------------------------------- #
# Python wrappers
# --------------------------------------------------------------------------- #


def find(page: Page, key: str) -> dict | None:
    _ensure(page)
    return page.eval("__kt.find(%s)" % _js_array(SELECTORS[key]))


def fill(page: Page, key: str, value: Any) -> dict | None:
    _ensure(page)
    return page.eval("__kt.fill(%s, %s)" % (_js_array(SELECTORS[key]), _js_str(value)))


def click(page: Page, key: str) -> dict | None:
    _ensure(page)
    return page.eval("__kt.clickSels(%s)" % _js_array(SELECTORS[key]))


def click_text(page: Page, keywords: Iterable[str], scope: str | None = None) -> dict | None:
    _ensure(page)
    scope_js = _js_str(scope) if scope else "null"
    return page.eval(
        "__kt.clickText(%s, %s)" % (_js_array([k.lower() for k in keywords]), scope_js)
    )


def row_click(page: Page, marker: str, keywords: Iterable[str]) -> dict | None:
    _ensure(page)
    return page.eval(
        "__kt.rowClick(%s, %s)" % (_js_str(marker), _js_array([k.lower() for k in keywords]))
    )


def body_has(page: Page, keywords: Iterable[str]) -> list[str]:
    _ensure(page)
    return page.eval("__kt.bodyHas(%s)" % _js_array(list(keywords))) or []


def _js_array(items: Iterable[Any]) -> str:
    import json

    return json.dumps(list(items))


def _js_str(value: Any) -> str:
    import json

    # bool must survive as a JSON boolean: "true"/"false" strings would make
    # the page-side checkbox logic (value === true) uncheck the box.
    if isinstance(value, (bool, int, float)):
        return json.dumps(value)
    return json.dumps(str(value))


def _ensure(page: Page) -> None:
    """(Re)inject helpers after any navigation (each document starts clean)."""
    if not page.eval("typeof window.__kt === 'object' && window.__kt !== null"):
        inject_helpers(page)


# --------------------------------------------------------------------------- #
# Selector contract -- IDs from src/kanade/web/account-login.html and admin.html.
# --------------------------------------------------------------------------- #

SELECTORS: dict[str, list[str]] = {
    "login_name": ["#account-login-name", 'input[name="login"]'],
    "login_password": ["#account-login-pass", 'input[name="password"]'],
    "login_submit": ["#account-login-form button[type=submit]"],
    # service policy form (#svc-form)
    "svc_provider": ["#svc-provider"],
    "svc_stun": ["#svc-stun"],
    "svc_relay": ["#svc-relay"],
    "svc_ref": ["#svc-ref"],
    "svc_keyver": ["#svc-keyver"],
    "save_policy": ["#svc-form button[type=submit]"],
    # node form (#node-form)
    "add_node": ["#node-new"],
    "node_kind": ["#node-kind"],
    "node_urls": ["#node-urls"],
    "node_region": ["#node-region"],
    "node_priority": ["#node-priority"],
    "node_enabled": ["#node-enabled"],
    "save_node": ["#node-form button[type=submit]"],
    # session
    "logout": ["#logout"],
}

TEXT: dict[str, list[str]] = {
    "edit": ["编辑", "edit"],
    "delete": ["删除", "delete"],
    "last_stun_guard": ["last valid configured stun", "最后一个"],
}
