"""Kanade administration CLI (M1).

Invite-only account provisioning happens here: there is no public sign-up
endpoint, so an operator with database access creates each account, optionally
sets a password reset, disables users and lists/inspects what exists.

Passwords are only ever read with :func:`getpass.getpass` (never from argv, so
they cannot leak into shell history or the process list).  The one exception is
``--password-stdin`` which reads a single line from stdin for scripted
provisioning of throwaway test accounts.

Usage (run from the Kanade project root)::

    uv run python -m kanade.cli --help
    uv run python -m kanade.cli user create --login alice --display-name Alice
    uv run python -m kanade.cli user list
    uv run python -m kanade.cli user passwd --login alice
    uv run python -m kanade.cli user disable --login alice
    uv run python -m kanade.cli user enable --login alice
    uv run python -m kanade.cli installation list --login alice

Schema creation is owned by Alembic (``alembic upgrade head``); this CLI never
creates or drops tables.

Every command commits on success and rolls back on failure; the CLI never
prints password hashes, token values or private keys.
"""

from __future__ import annotations

import argparse
import getpass
import sys
from contextlib import contextmanager
from typing import Callable, Iterator, Sequence

from sqlalchemy import select
from sqlalchemy.orm import Session

from kanade.persistence import identity as store
from kanade.persistence.db import engine
from kanade.security import identity as sec

__all__ = ["build_parser", "main"]

MIN_PASSWORD_LENGTH = 12
EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2


class CliError(Exception):
    """Operator-facing error (printed without a traceback)."""


@contextmanager
def session_scope() -> Iterator[Session]:
    """Session per command: commit on success, roll back on any exception.

    The API hands transaction control to request handlers; the CLI does the same
    one level up so a partial provisioning step can never be half-applied.
    """
    session = Session(engine())
    try:
        yield session
        session.commit()
    except BaseException:
        session.rollback()
        raise
    finally:
        session.close()


def _read_password(prompt: str, *, confirm: bool, from_stdin: bool = False) -> str:
    """Read a password with getpass (or one stdin line for scripted provisioning)."""
    if from_stdin:
        line = sys.stdin.readline()
        if not line:
            raise CliError("no password supplied on stdin")
        return line.rstrip("\r\n")
    password = getpass.getpass(prompt)
    if confirm:
        repeated = getpass.getpass("Repeat password: ")
        if password != repeated:
            raise CliError("passwords do not match")
    return password


def _validate_password(password: str) -> None:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise CliError(f"password must be at least {MIN_PASSWORD_LENGTH} characters")


def _require_user(db: Session, login: str) -> store.User:
    user = store.get_user_by_login(db, login)
    if user is None:
        raise CliError(f"no such user: {login}")
    return user


def _fmt_ts(value: int | None) -> str:
    return "-" if value is None else _iso_utc(value)


def _iso_utc(value: int) -> str:
    """Render a Unix-second timestamp as UTC ISO-8601 (no local-time guessing)."""
    import datetime as _dt

    return _dt.datetime.fromtimestamp(int(value), tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #


def cmd_user_create(args: argparse.Namespace) -> int:
    password = _read_password(
        f"Password for {args.login}: ",
        confirm=not args.password_stdin,
        from_stdin=args.password_stdin,
    )
    _validate_password(password)
    with session_scope() as db:
        if store.get_user_by_login(db, args.login) is not None:
            raise CliError(f"login already exists: {args.login}")
        user = store.create_user(
            db,
            login=args.login,
            password=password,
            display_name=args.display_name,
            role=args.role,
        )
        print(f"created user {user.login} (id={user.id}, role={user.role})")
    return EXIT_OK


def cmd_user_list(args: argparse.Namespace) -> int:
    with session_scope() as db:
        rows = db.execute(select(store.User).order_by(store.User.login_norm)).scalars().all()
        if not rows:
            print("no users")
            return EXIT_OK
        for user in rows:
            state = "disabled" if user.disabled_at is not None else "active"
            print(f"{user.login}\trole={user.role}\tstate={state}\tid={user.id}")
    return EXIT_OK


def cmd_user_passwd(args: argparse.Namespace) -> int:
    password = _read_password(
        f"New password for {args.login}: ",
        confirm=not args.password_stdin,
        from_stdin=args.password_stdin,
    )
    _validate_password(password)
    with session_scope() as db:
        user = _require_user(db, args.login)
        store.set_password(db, user, password)
        revoked = store.revoke_user_families(db, user.id)
        print(f"password updated for {user.login}; revoked {revoked} token famil(y/ies)")
    return EXIT_OK


def _set_disabled(login: str, disabled: bool) -> int:
    with session_scope() as db:
        user = _require_user(db, login)
        store.set_user_disabled(db, user, disabled)
        print(f"{user.login} is now {'disabled' if disabled else 'active'}")
    return EXIT_OK


def cmd_user_disable(args: argparse.Namespace) -> int:
    return _set_disabled(args.login, True)


def cmd_user_enable(args: argparse.Namespace) -> int:
    return _set_disabled(args.login, False)


def cmd_installation_list(args: argparse.Namespace) -> int:
    with session_scope() as db:
        user = _require_user(db, args.login)
        rows = store.list_installations(db, user.id)
        if not rows:
            print(f"no installations for {user.login}")
            return EXIT_OK
        for row in rows:
            state = "revoked" if row.revoked_at is not None else "active"
            fingerprint = _fingerprint(row.public_key)
            print(
                f"{row.id}\trole={row.role}\tstate={state}\tkey_version={row.key_version}"
                f"\tlabel={row.label or '-'}\tfingerprint={fingerprint}"
                f"\tcreated={_fmt_ts(row.created_at)}\tlast_seen={_fmt_ts(row.last_seen_at)}"
            )
    return EXIT_OK


def cmd_installation_revoke(args: argparse.Namespace) -> int:
    with session_scope() as db:
        installation = store.get_installation(db, args.installation_id)
        if installation is None:
            raise CliError(f"no such installation: {args.installation_id}")
        if args.login:
            user = _require_user(db, args.login)
            if installation.owner_id != user.id:
                raise CliError("installation does not belong to that user")
        store.revoke_installation(db, installation)
        print(f"revoked installation {installation.id}")
    return EXIT_OK


def _fingerprint(public_key: str) -> str:
    try:
        return sec.public_key_fingerprint(public_key)
    except (ValueError, TypeError):
        return "invalid-key"


# --------------------------------------------------------------------------- #
# Parser
# --------------------------------------------------------------------------- #


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kanade.cli",
        description="Kanade M1 administration: invite-only accounts and installations.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    user = sub.add_parser("user", help="manage accounts")
    user_sub = user.add_subparsers(dest="user_command", required=True)

    create = user_sub.add_parser("create", help="create an account (prompts for a password)")
    create.add_argument("--login", required=True, help="login name, stored case-insensitively")
    create.add_argument("--display-name", default=None, help="optional display name")
    create.add_argument(
        "--role",
        default=store.ROLE_USER,
        choices=store.USER_ROLES,
        help="user role (admin manages service config only, never implicit device access)",
    )
    create.add_argument(
        "--password-stdin",
        action="store_true",
        help="read one password line from stdin instead of prompting (scripted/test use)",
    )
    create.set_defaults(handler=cmd_user_create)

    listing = user_sub.add_parser("list", help="list accounts")
    listing.set_defaults(handler=cmd_user_list)

    passwd = user_sub.add_parser("passwd", help="set a new password and revoke token families")
    passwd.add_argument("--login", required=True)
    passwd.add_argument("--password-stdin", action="store_true")
    passwd.set_defaults(handler=cmd_user_passwd)

    disable = user_sub.add_parser("disable", help="disable an account and revoke its tokens")
    disable.add_argument("--login", required=True)
    disable.set_defaults(handler=cmd_user_disable)

    enable = user_sub.add_parser("enable", help="re-enable an account")
    enable.add_argument("--login", required=True)
    enable.set_defaults(handler=cmd_user_enable)

    installation = sub.add_parser("installation", help="inspect and revoke installations")
    installation_sub = installation.add_subparsers(dest="installation_command", required=True)

    inst_list = installation_sub.add_parser("list", help="list a user's installations")
    inst_list.add_argument("--login", required=True)
    inst_list.set_defaults(handler=cmd_installation_list)

    inst_revoke = installation_sub.add_parser(
        "revoke",
        help="revoke an installation (does NOT touch Sunshine's native certificate trust)",
    )
    inst_revoke.add_argument("installation_id")
    inst_revoke.add_argument("--login", default=None, help="verify ownership against this account")
    inst_revoke.set_defaults(handler=cmd_installation_revoke)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    handler: Callable[[argparse.Namespace], int] = getattr(args, "handler", None)
    if handler is None:  # pragma: no cover - argparse enforces a subcommand
        parser.print_help()
        return EXIT_USAGE
    try:
        return int(handler(args))
    except CliError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:  # pragma: no cover - interactive only
        print("aborted", file=sys.stderr)
        return EXIT_ERROR
    except store.IdentityError as exc:
        print(f"error: {exc.code}: {exc.message}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover - module entry point
    raise SystemExit(main())
