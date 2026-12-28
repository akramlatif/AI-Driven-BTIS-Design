# BTIS backend guide

Follow the [root setup guide](../README.md). Run commands from `btis/backend`. The active frontend is `app/` at the repository root. The old `frontend-new` directory is incomplete.

## Inputs and scoring

Use `POST /api/auth/login` with a JSON username and password. Send the returned access token as a Bearer token. Tokens last eight hours. Logout revokes the current session and password changes invalidate existing sessions.

Send one event to `POST /api/behavior/log` under the authenticated account. For example, a document access event can look like this.

```json
{"action_type":"file_access","resource_type":"document","sensitivity_level":"low","session_duration_minutes":15}
```

If the model is unavailable the event is saved with HTTP 202 and `processed=false`. A missing prediction is unknown. The administrator can retrain from **ML Models** or `POST /api/ml/retrain-all`. Training uses up to the latest 20,000 logged events and excludes known anomalies. The minimum is 10 eligible events globally and 5 for each personal model. These minimums permit small demonstrations and do not establish data quality. Training is manual so operators can review baseline data. Unscored historical events are not backfilled. Prediction uses the personal model when available and falls back to the global model.

Training and inference share ten features including UTC hour, duration and event-type indicators. Feature deviations show absolute standardized values. They do not measure causal importance. The 0–100 anomaly score is a rescaled decision value, not a probability. In demo mode the global model is evaluated against a separate synthetic sample of normal events and a scripted scenario. Precision, recall, F1 and confusion counts apply only to this controlled example. Many events within the simulation are correlated. Independent labeled data is needed for real-world evaluation.

Risk combines behavior (30%), access (20%), timing (15%), volume (15%), privilege (10%) and context (10%). The engine checks active accounts every five minutes and checks detected anomalies immediately. Increases take effect immediately. Falling scores retain up to 95% of their previous value per hour unless current activity warrants more. Risk bands start at 0 for low, 25 for medium, 50 for high and 75 for critical. Crossing upward into high or critical generates an alert. Critical alerts may automatically flag an account. Flagging indicates review and does not disable login.

## Roles and configuration

All three roles can review monitoring data, submit their own events, request predictions and manage their session. Analysts and administrators can manage alerts, incidents and flags. Administrators manage users, baselines, rules and training. Only administrators in demo mode can trigger simulations.

Optional settings live in `btis/backend/.env`. Never commit credentials, private logs, databases or trained models.

| Setting | Purpose |
| --- | --- |
| DATABASE_URL | Regular database, defaults to SQLite in the Flask instance directory |
| BTIS_MODEL_DIR | Trusted local model directory for regular mode |
| BTIS_ORIGINS | Comma-separated dashboard origins, defaults to localhost and 127.0.0.1 on port 5173 |
| SECRET_KEY, JWT_SECRET_KEY | Private random keys, generated per process when omitted in development |
| BTIS_ENV | Production requires PostgreSQL, explicit keys of at least 32 characters and disabled demo mode |
| ALERT_EMAIL_ENABLED | Off by default. Enable only after configuring mail and reviewing recipients |
| MAIL_SERVER, MAIL_PORT, MAIL_USERNAME, MAIL_PASSWORD, ALERT_RECIPIENT_EMAIL | SMTP and recipient settings. Active admin email addresses are also included |

Only load model files from trusted storage. The included startup command runs a local single-process development server. Before deployment, configure HTTPS, a supported application server, a single scheduler, database migrations, backups and an explicit retention policy. The API health check reports database availability and global model readiness. The dashboard listens for alert changes and refreshes periodically.
