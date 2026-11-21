"""Browser-driven acceptance tests for the Kanade admin WebUI.

Everything in this package is *opt-in*: unless ``KANADE_BROWSER_TEST=1`` is set
and a usable Microsoft Edge binary is found, every test here is skipped.  The
suite drives the preinstalled Windows Edge over the Chrome DevTools Protocol
(``websockets`` sync client, already in the environment -- no new dependencies)
against a *real* local uvicorn server:

* one disposable PostgreSQL schema via the shared ``isolated_database`` fixture;
* HTTPS on an ephemeral loopback port with a runtime-generated self-signed
  test-only certificate;
* runtime-ephemeral admin/ordinary passwords (never printed, never persisted);
* Edge profile / disk cache / TEMP all redirected to a disposable ``build``
  directory on D:.

Secrets are only ever checked through boolean assertions; nothing that could
contain a credential is dumped on failure.
"""
