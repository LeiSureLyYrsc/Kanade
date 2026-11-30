# Kanade account roles and ownership

Kanade has three account roles:

- **user** — ordinary account; it can use only its own installations and the
  grants issued to it.
- **admin** — can provision ordinary user accounts and retains separately
  guarded ICE/service-configuration privileges. Admin membership is created by
  the owner; admins cannot promote another account to admin. Admin does not
  imply account ownership or device access.
- **owner** — the single account-owner identity. The database permits at most
  one owner-role row. An owner is not implicitly granted host/client
  installations or broader rights over another user's devices; API rights and
  foreign-key ownership of hosts remain separate.

All three roles sign in at `/` using the same form. Admins and the owner open
account and ICE settings from inside the portal without a second login. On
both HTTP and HTTPS, privileged actions check the current server-side role
and a browser write requires the session's CSRF token. Signing out from
either view signs out of the entire portal. After upgrading from the prior
split-login version, sign in once again; no accounts need to be recreated.

## Fresh database

After migrations, create the first owner from a trusted interactive terminal:

```sh
python -m kanade.cli init-admin
```

The command prompts for a login and a confirmed 12–1024 character password.
It never accepts a password on the command line, never overwrites an existing
login, and is a no-op if an owner already exists. `init-admin --check` exits 0
when an owner exists and 3 when owner setup/claim is still required.

## Existing installation upgrade

Migration `0004_owner_roles` is intentionally schema-only: it preserves every
legacy account's role, ID, installation/host ownership, and credentials. This
is a deliberate security change from the provisional plan to auto-promote one
unambiguous legacy admin. **Even a sole active admin is not automatically made
owner.** Historically, admin meant service-configuration access; uniqueness is
not proof that the account was intended to own the deployment. Multiple legacy
admins are of course not auto-elected either.

Downgrading migration 0004 is refused while any owner-role account remains.
Transferring ownership alone does not remove the owner role and is not a
rollback procedure. For a rollback, restore a matching pre-migration database
backup with the old binary, or follow a separately approved operator rollback.
The migration does not rewrite or delete accounts as a rollback shortcut.

An operator with trusted local database/CLI access must explicitly name the
active admin account to claim ownership:

```sh
python -m kanade.cli owner claim --login EXISTING_ADMIN_LOGIN
```

If multiple legacy admins exist, this exact selection is the operator's
decision; no account is chosen automatically. Claim requires that the named
account exists, is active, and currently has role `admin`. It promotes that
account in one transaction and revokes its existing bearer token families and
admin-web browser sessions so an older credential cannot cross the privilege
boundary. There is no public API for claiming ownership.

If all legacy admin accounts are disabled, first use the trusted local
`user enable --login LOGIN` command for the chosen account, then run the claim
command. Enabling revokes any credentials that account had before it was
disabled.

To transfer from a current owner to another active admin:

```sh
python -m kanade.cli owner claim --login NEXT_ADMIN_LOGIN --transfer
```

Transfer demotes the former owner to admin and promotes the explicitly named
active admin atomically. It revokes bearer families and browser sessions for
both accounts. The unique-owner constraint and the serialized user-table lock
prevent concurrent claims/transfers from creating two owners or losing the
owner during the handoff. Do not edit the `users.role` values directly.
The owner may grant the admin role to additional accounts (for a trusted local
operator, use `user create --role admin`); admin accounts can create ordinary
user accounts. Owner status itself is assigned only through `owner claim`.

## Account maintenance

```sh
python -m kanade.cli user list
python -m kanade.cli user role --login LOGIN --role user
python -m kanade.cli user role --login LOGIN --role admin
python -m kanade.cli user passwd --login LOGIN
python -m kanade.cli user disable --login LOGIN
python -m kanade.cli user enable --login LOGIN
```

The general role command cannot assign or demote an owner; use the explicit
owner claim/transfer flow. An active last owner cannot be disabled. To disable
an owner, first transfer ownership to another active admin. Password changes,
role changes, disable, and re-enable revoke the affected account's bearer token
families and web sessions. The revocation covers bearer families and the
`admin_web_sessions` rows in the shared persistence store. Re-enable never
revives pre-disable credentials.
Accounts are retained rather than deleted, and host/device foreign-key ownership
is not rewritten by role changes.
