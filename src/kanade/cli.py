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
    uv run python -m kanade.cli init-admin
    uv run python -m kanade.cli init-admin --check
    uv run python -m kanade.cli owner claim --login old-admin
    uv run python -m kanade.cli user list
    uv run python -m kanade.cli user role --login alice --role admin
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
import warnings
from contextlib import contextmanager
from typing import Callable, Iterator, Sequence

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from kanade.persistence import identity as store
from kanade.persistence.db import engine
from kanade.security import identity as sec

__all__ = ["build_parser", "main"]

MIN_PASSWORD_LENGTH = 12
EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_ADMIN_MISSING = 3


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


def _validate_init_admin_password(password: str) -> None:
    """Enforce the admin web-login password bound for bootstrap credentials."""
    _validate_password(password)
    if len(password) > 1024:
        raise CliError("password must be at most 1024 characters")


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


def _has_admin(db: Session) -> bool:
    """Return whether an owner account exists, including a disabled owner."""
    return (
        db.execute(
            select(store.User.id)
            .where(store.User.role == store.ROLE_OWNER)
            .limit(1)
        ).scalar_one_or_none()
        is not None
    )


def _has_legacy_admin(db: Session) -> bool:
    """Return whether a pre-owner admin exists, including disabled accounts."""
    return (
        db.execute(
            select(store.User.id)
            .where(store.User.role == store.ROLE_ADMIN)
            .limit(1)
        ).scalar_one_or_none()
        is not None
    )


def _admin_exists() -> bool:
    """Check for an owner in a short-lived, read-only session."""
    with Session(engine()) as db:
        return _has_admin(db)


def _legacy_admin_exists() -> bool:
    with Session(engine()) as db:
        return _has_legacy_admin(db)


def _interactive_tty_available() -> bool:
    """Require an actual terminal for both prompts and all CLI output."""
    try:
        return all(stream.isatty() for stream in (sys.stdin, sys.stdout, sys.stderr))
    except (AttributeError, OSError):
        return False


def cmd_init_admin(args: argparse.Namespace) -> int:
    """Create the first owner interactively, without overriding legacy admins."""
    try:
        exists = _admin_exists()
        legacy_admin_exists = _legacy_admin_exists()
    except Exception as exc:
        raise CliError("could not check administrator accounts") from exc

    if args.check:
        if exists:
            print("owner exists")
            return EXIT_OK
        if legacy_admin_exists:
            print("legacy administrator exists; an explicit owner claim is required")
            return EXIT_ADMIN_MISSING
        print("no owner exists")
        return EXIT_ADMIN_MISSING

    # Idempotence is intentionally checked before requiring a terminal: reruns
    # in an entrypoint or deployment script never prompt after first success.
    if exists:
        print("owner already exists; no changes made")
        return EXIT_OK

    # Migration deliberately preserves legacy admin identities.  Their old
    # administrator role did not establish ownership, so the operator must
    # explicitly select an active account with `owner claim` instead of
    # silently choosing or overwriting one here.
    if legacy_admin_exists:
        raise CliError(
            "legacy administrator exists; select an active account with `owner claim --login`"
        )

    if not _interactive_tty_available():
        raise CliError("init-admin requires an interactive terminal")

    try:
        login = input("Owner login: ")
        # getpass normally warns and falls back to echoed input when the terminal
        # cannot disable echo. Promote that warning to an exception so bootstrap
        # never reads a password through an echoing fallback.
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            password = _read_password("Owner password: ", confirm=True)
    except CliError:
        raise
    except Exception as exc:
        raise CliError("could not read administrator credentials") from exc

    # Apply the web-login password contract before acquiring the users-table
    # lock; the legacy user-create command intentionally retains its old policy.
    _validate_init_admin_password(password)

    # Do not keep a transaction or lock while collecting credentials. The
    # PostgreSQL table lock below serializes the final check and insert against
    # every normal INSERT into users, including concurrent ordinary-user adds.
    created_login: str | None = None
    try:
        with session_scope() as db:
            if db.get_bind().dialect.name != "postgresql":
                raise CliError("init-admin requires PostgreSQL")
            db.execute(text("LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE"))
            if not _has_admin(db):
                if _has_legacy_admin(db):
                    raise CliError(
                        "legacy administrator exists; select an active account with `owner claim --login`"
                    )
                try:
                    store.create_user(
                        db,
                        login=login,
                        password=password,
                        role=store.ROLE_OWNER,
                    )
                    created_login = login.strip()
                except ValueError as exc:
                    if str(exc) == "login already exists":
                        raise CliError("login already exists; no account was changed") from exc
                    # Store validation errors describe the login, never the
                    # password. Avoid exposing arbitrary backend exception text.
                    raise CliError("invalid owner login") from exc
    except CliError:
        raise
    except Exception as exc:
        raise CliError("could not create owner") from exc

    # session_scope has committed before success is reported. In a concurrent
    # race another initializer may have won while this invocation was prompting.
    if created_login is None:
        print("owner already exists; no changes made")
    else:
        print(f"created owner {created_login}")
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
        revoked = store.set_password(db, user, password)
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


def cmd_user_role(args: argparse.Namespace) -> int:
    with session_scope() as db:
        user = _require_user(db, args.login)
        before = user.role
        store.set_user_role(db, user, args.role)
        print(f"{user.login} role changed from {before} to {args.role}")
    return EXIT_OK


def cmd_owner_claim(args: argparse.Namespace) -> int:
    with session_scope() as db:
        user = _require_user(db, args.login)
        if user.role == store.ROLE_OWNER:
            print(f"{user.login} is already the owner; no changes made")
            return EXIT_OK
        previous = db.execute(
            select(store.User.login)
            .where(store.User.role == store.ROLE_OWNER)
            .limit(1)
        ).scalar_one_or_none()
        owner = store.claim_owner(db, user, transfer=args.transfer)
        if previous and previous != owner.login:
            print(
                f"ownership transferred from {previous} to {owner.login}; "
                "revoked sessions for both accounts"
            )
        else:
            print(f"claimed owner role for {owner.login}; revoked its existing sessions")
    return EXIT_OK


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
        choices=(store.ROLE_USER, store.ROLE_ADMIN),
        help="user role (owner is assigned only through the local owner claim flow)",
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

    role = user_sub.add_parser("role", help="change a user's non-owner role")
    role.add_argument("--login", required=True)
    role.add_argument("--role", required=True, choices=(store.ROLE_USER, store.ROLE_ADMIN))
    role.set_defaults(handler=cmd_user_role)

    disable = user_sub.add_parser("disable", help="disable an account and revoke its tokens")
    disable.add_argument("--login", required=True)
    disable.set_defaults(handler=cmd_user_disable)

    enable = user_sub.add_parser("enable", help="re-enable an account")
    enable.add_argument("--login", required=True)
    enable.set_defaults(handler=cmd_user_enable)

    init_admin = sub.add_parser(
        "init-admin",
        help="interactively create the first owner account",
    )
    init_admin.add_argument(
        "--check",
        action="store_true",
        help="check whether an owner exists without prompting",
    )
    init_admin.set_defaults(handler=cmd_init_admin)

    owner = sub.add_parser("owner", help="claim or transfer owner status locally")
    owner_sub = owner.add_subparsers(dest="owner_command", required=True)
    claim = owner_sub.add_parser(
        "claim",
        help="promote a selected active admin to owner (trusted local operator only)",
    )
    claim.add_argument("--login", required=True, help="existing active admin account")
    claim.add_argument(
        "--transfer",
        action="store_true",
        help="transfer from the current owner, demoting that owner to admin",
    )
    claim.set_defaults(handler=cmd_owner_claim)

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
