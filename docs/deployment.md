# Deploy Kanade with Docker Compose

This bundle runs one Kanade API instance, PostgreSQL 17, a one-shot Alembic migration, and Caddy for HTTPS. The only published ports are Caddy's 80 and 443; PostgreSQL and Uvicorn have no host port mappings. Run these commands on the intended deployment host, not on the development workstation.

## Prerequisites

- Docker Engine and Docker Compose v2. Keep `docker-compose.yml` and `deploy/Caddyfile` in their original relative locations when extracting the `kanade-deployment` Actions artifact.
- An HTTPS hostname you control. For Caddy's automatic public certificates, the hostname must resolve to this host, and TCP 80/443 must reach Caddy. Supply a hostname only, not a URL or path. Open UDP 443 only if using HTTP/3.
- Read access to the **private** `ghcr.io/leisurelyyrsc/kanade` package. On the deployment host, use `docker login ghcr.io --username YOUR_GITHUB_LOGIN` and enter an authorized registry credential at the prompt, or use your secret manager with `--password-stdin`. For an interactive GitHub credential, a classic PAT needs `read:packages` and the account needs permission to pull the package. Do not paste credentials into Compose, command arguments, Git, or logs. CI uses its own `GITHUB_TOKEN`, not a personal credential.

## Configure and start

Have your secret manager provision a private env file **outside the checkout**, readable only by the deployment operator. In the examples it is `/secure/kanade.env`. Replace every placeholder below; these are not runnable values and must not be committed:

```dotenv
KANADE_DOMAIN=kanade.example.com
POSTGRES_PASSWORD='<generated PostgreSQL password>'
KANADE_DATABASE_URL='postgresql+psycopg://kanade:<url-encoded-password>@db:5432/kanade'
KANADE_SECRET='<random secret of at least 32 bytes represented as text>'
```

Use the same PostgreSQL password in both settings, percent-encoding it in the URL if needed. Keep `KANADE_SECRET` stable across restarts. The env file and container environment are accessible to operators with Docker access; restrict that access and do not print the expanded Compose configuration or upload it to CI.

The proxy uses `172.31.255.2` and the app `172.31.255.3` on the `172.31.255.0/29` edge network. If this overlaps a host or Docker network, set `KANADE_EDGE_SUBNET`, `KANADE_PROXY_IP`, and `KANADE_APP_IP` together in the env file, choosing an unused subnet and two distinct free addresses within it. The database has a separate internal network.

```sh
docker compose --env-file /secure/kanade.env config --quiet
docker compose --env-file /secure/kanade.env pull
docker compose --env-file /secure/kanade.env up -d
docker compose --env-file /secure/kanade.env ps -a
```

The database must become healthy before the `migrate` service runs `alembic upgrade head`. It must exit successfully before the app starts. After startup, create the first administrator in a terminal:

```sh
docker compose --env-file /secure/kanade.env exec app \
  python -m kanade.cli user create --login admin --role admin
```

The CLI prompts twice for a password (at least 12 characters). An existing login is not overwritten. The `user passwd --login admin` subcommand can reset it interactively. Then open `https://<your-hostname>/` and sign in. Always use the same canonical HTTPS origin; admin login and writes reject insecure or mismatched origins, and writes require CSRF protection. Caddy terminates TLS and the app accepts forwarded scheme information only from the designated proxy address. Do not expose Uvicorn or bypass certificate validation. For an isolated local Compose check at `https://localhost/`, Caddy uses its local CA; trust that CA explicitly in the test client instead of disabling verification.

See [ICE administration](ice-admin.md) for STUN/TURN settings. No TURN credentials are needed to start the service or bootstrap the admin account. If authorized later, inject provider-specific secrets into the app process as described there; configuring the deployment bundle itself does not create or change Cloudflare resources.

## Upgrade and recover

The bundle selects `:latest`. CI publishes a `sha-<full Git commit SHA>` tag for each published build, keeps it on reruns, and promotes the verified image of the current `main` tip to `:latest`. Use the OCI digest (`ghcr.io/leisurelyyrsc/kanade@sha256:…`) to pin an exact image; if overriding the image, select the same digest for the app and migration services.

Back up PostgreSQL and record the current digest before upgrading. For a single-instance maintenance window, stop the proxy and app, pull the new images, and run `up -d` again as above. Check that the migration exits successfully and that `https://<your-hostname>/` works before reopening access. An image rollback alone does not undo a schema migration: restore the matching database backup when necessary. Preserve the named database and Caddy volumes; `docker compose down --volumes` deletes them.
