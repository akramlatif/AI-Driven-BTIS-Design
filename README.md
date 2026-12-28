# AI-Driven BTIS Design

## Behavioral Threat Intelligence System

BTIS is an academic security operations dashboard. It combines Isolation Forest event predictions with a weighted 24-hour risk score. Analysts can review alerts, inspect recent activity and flag accounts for investigation.

![Dashboard with synthetic activity](docs/dashboard.png)

## Investigate an alert

[Open the Vercel demo](https://btis-akramlatif.vercel.app/) and select **Replay incident**. In **Alerts**, filter by severity, status, ID, title or username. Acknowledge an alert, then open **Analyst activity** to review the action. You can also flag an account in **Users at Risk**. Reset or replay the demo to clear local actions.

- **Overview** shows seven UTC days of peak risk. Download a PDF summary including model statistics. A missing day is distinct from a zero risk score.
- **ML Models** compares feature means for up to 2,000 scored events from the last 24 hours with the global training sample. It needs at least 30 events. The five largest changes appear in training standard deviations. A feature that was constant during training has no standardized scale. These descriptive shifts do not establish loss of accuracy.
- **Enable notifications** opts into generic browser alerts while the dashboard is open. Socket updates and 30-second polling refresh the connected dashboard. Browser notifications occur when the number of new alerts increases between refreshes.
- Alerts and at-risk accounts load in pages of ten. CSV export requests all matching alert pages on demand. The connected activity log stores successful alert, incident and flag actions in the same transaction as the change. Only analysts and administrators may view it.

![Model drift in the synthetic replay](docs/model-drift.png)

## Project structure

- `btis/backend/` contains the Flask API, SQLAlchemy models, alert management, scheduler and scikit-learn pipeline.
- `app/` contains the React dashboard, TypeScript API client and frontend tests.
- `docs/screenshots/` preserves [earlier demonstration screenshots](docs/screenshots/README.md), including the email notification example. The screenshots on this page show the current dashboard.

## Run locally on Windows

Clone the repository with `git clone https://github.com/akramlatif/AI-Driven-BTIS-Design.git` or open your existing checkout. Use Python 3.14 and Node.js 24 or 25. From the repository root in PowerShell, start the API in demo mode.

```powershell
py -3.14 -m venv .venv-btis
.\.venv-btis\Scripts\python.exe -m pip install -r btis/backend/requirements.txt
Set-Location -LiteralPath btis/backend
..\..\.venv-btis\Scripts\python.exe start.py --demo
```

Choose an initial password of at least 12 characters when prompted. Sign in as `admin`. For noninteractive setup, supply `BTIS_ADMIN_PASSWORD` privately on first run. Startup preserves existing accounts and passwords. Demo training can take a while on first launch.

Open a second PowerShell terminal from the root.

```powershell
Set-Location -LiteralPath app
npm.cmd ci
npm.cmd run dev
```

Open [the dashboard](http://localhost:5173). Select **Simulate threat**, check the calculated score and review alerts. Open **ML Models** for the global model's evaluation. **Behavior Analysis** lists the latest events in UTC.

Demo mode uses a separate SQLite database and model directory. Email delivery is disabled. The sample users have random passwords. The simulation inserts synthetic events and scores them with the current models. The result can vary and a new alert requires a transition into a higher alert band.

![Synthetic model evaluation](docs/evaluation.png)

## Working with monitored data

Omit `--demo` to use the configured database without generating synthetic records. Review an existing database for old sample data and change any legacy default passwords before using it. The server does not migrate, remove or relabel existing data. Old model files are ignored. Retrain using the new feature schema.

The backend accepts authenticated JSON events. It does not collect workstation logs automatically. Start with approved baseline data and review it before training. See the [backend guide](btis/README.md) for input fields, limitations and configuration. This prototype has not been validated against real-world threats.

## Checks

From `btis/backend` run `..\..\.venv-btis\Scripts\python.exe -m unittest discover -s tests -v`. The suite uses an in-memory database, temporary models and disabled email. In `app`, run `npm.cmd test`, `npm.cmd run lint` and `npm.cmd run build`. GitHub Actions runs these checks on pushes and pull requests.

## Vercel demo

[Open the public demo](https://btis-akramlatif.vercel.app/) · [View the recorded incident](docs/vercel-demo.png)

The repository-root Vercel configuration builds the active `app/` dashboard. If no API URL is set, this Vercel build uses a recorded synthetic session. Select **Replay incident**, open **Alerts**, then acknowledge or resolve the alert. **Reset** restores the baseline. Reloading clears changes. No API credentials, live training, monitoring or notification delivery are needed for the demo.

To reproduce the static build from `app/` in PowerShell, set `$env:VITE_PUBLIC_PREVIEW='true'` and run `npm.cmd run build` without a `VITE_API_URL`. Publish only `app/dist/`. To regenerate the recording, run `..\..\.venv-btis\Scripts\python.exe export_preview.py` from `btis/backend/` and review the generated JSON before publishing. The exporter uses an in-memory database, synthetic users, temporary models and disabled mail.

For live monitoring, configure a persistent Flask service with Socket.IO, stored models and one scheduler as described in the [backend guide](btis/README.md). Set the dashboard's `VITE_API_URL` to its HTTPS API base including `/api` and allow the exact dashboard origin on the service. The API URL takes priority over preview mode. Local development retains the normal sign-in flow.

## Persistent deployment

See the [Compose deployment guide](deploy/README.md) for the optional PostgreSQL, Flask, Socket.IO and HTTPS stack. It is separate from the public replay.

## GitHub Pages

The existing GitHub Pages workflow publishes the frontend only on pushes to `main`. The active development branch is `master`. Pages needs a separately hosted HTTPS backend, the `VITE_API_URL` build variable and an allowed frontend origin on the API.

## Author

Akram Latif
Cyber Security Student

## License

This project is developed for educational and research purposes.
