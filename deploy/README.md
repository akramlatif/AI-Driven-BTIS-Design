# Persistent BTIS service

The public Vercel site stays in replay mode. This optional Compose stack runs Flask with one threaded Gunicorn worker, Socket.IO, one risk scheduler, PostgreSQL and Caddy. No paid service is provisioned by the repository. Use a separate dashboard deployment for monitored data.

## Start on a dedicated host

1. Install Docker Engine with Compose v2. Point a DNS name to the host and allow inbound TCP 80 and 443 for Caddy. Keep PostgreSQL and the internal API off the public network.
2. At the repository root, copy `.env.example` to `.env` and restrict access to the deployment account. Use a separate random hexadecimal value for each password and key, for example by running `openssl rand -hex 32` for each one. The database password must be URL-safe. Enter the API hostname without a scheme in `API_DOMAIN`. Set `BTIS_ORIGINS` to the exact HTTPS dashboard origin without a trailing slash. Keep these values private.
3. Run `docker compose config --quiet` then `docker compose up -d --build --wait`. Check `docker compose ps` and visit `https://your-api.example.org/api/health`. A fresh system reports untrained until it has eligible records.
4. Sign in to a separate frontend built with `VITE_API_URL=https://your-api.example.org/api` and the initial admin password. Store that password privately, then remove its value from the host environment and recreate the API with `docker compose up -d --wait api`. Existing credentials and sessions use the database and the same signing keys.
5. Review account roles, ingest approved baseline events and train the model before using alerting. The [backend guide](../btis/README.md) covers roles and training. Email is disabled. Browser alerts require permission and an open dashboard.

## Operations

- Keep a single API replica. Each worker starts its own scheduler and maintains its own connections and model cache. Multiple workers require a separate scheduler and shared messaging.
- Back up the database and model volume to restricted storage. For example, write a database dump inside the database container with `docker compose exec db pg_dump -U postgres -Fc -f /tmp/btis.dump btis`, then copy it to your backup location with `docker compose cp db:/tmp/btis.dump ./btis.dump`. Move the dump out of the checkout and verify restoration on an isolated host. Never publish dumps or trained models.
- The initial SQL script runs only when creating a new PostgreSQL volume. Changing a password in the environment alone does not rotate a database role. Keep existing secrets and volumes when restarting. Do not remove volumes during updates.
- Startup creates missing tables, including the analyst log. Schema changes to existing tables and migration of any existing SQLite data need a separate migration plan. The stack starts with an empty database.
- Set a retention policy before collecting live data. The dashboard shows the latest 50 analyst actions. The underlying table retains older entries. Audit rows are ordinary database records and have no tamper-proof guarantees.
- GitHub Actions builds the API container and checks a disposable PostgreSQL database, authentication across a restart, logout revocation and the integration suite. The public proxy still needs verification on the chosen host.
