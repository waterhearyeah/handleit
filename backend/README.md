# handleit backend

FastAPI service that feeds the React app in `../handleit`. It reads device
information from the Wazuh Server API (manager only, port 55000).

## Setup (once)

Run from this `backend` folder, in PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

Then open `.env` and fill in the `WAZUH_*` values. `.env` is git-ignored;
never put real values in `.env.example`.

| Variable | Meaning |
|---|---|
| `WAZUH_API_URL` | Manager API address, e.g. `https://<manager-ip>:55000` |
| `WAZUH_API_USER` / `WAZUH_API_PASSWORD` | Wazuh API user |
| `WAZUH_VERIFY_SSL` | `false` (default) for the lab's self-signed certificate |
| `WAZUH_ALERTS_PATH` | Path to the manager's `alerts.json` (used from phase 2) |

## Run

```powershell
python -m app.main          # API on http://127.0.0.1:8000, auto-reload
python -m app.wazuh_client  # prints the Wazuh agent list (connection check)
python -m app.ingester      # follows alerts.json into SQLite (Ctrl+C to stop)
python -m app.ingester --once   # ingest what is there, then exit
python -m pytest            # tests; no Wazuh needed, the network is mocked
```

## Alerts

Alerts are read from the manager's `alerts.json`, never from the indexer.
The manager keeps that file in the Docker volume `wazuh_wazuh_logs`, which
Windows can read through Docker Desktop's WSL share while Docker Desktop is
running. Set in `.env`:

```
WAZUH_ALERTS_PATH=//wsl.localhost/docker-desktop/mnt/docker-desktop-disk/data/docker/volumes/wazuh_wazuh_logs/_data/alerts/alerts.json
```

The ingester opens the file read-only and stores alerts in `handleit.db`
(tables in `schema.sql`). It saves the byte offset it reached, detects the
daily rotation, and dedupes on the Wazuh alert id, so it can be stopped and
restarted freely. Severity comes only from `rule.level`
(`app/severity.py`): 0-6 low, 7-11 medium, 12-15 high.

Start the React app separately with `npm run dev` in `../handleit`. Vite
forwards `/api/*` to this backend, so `http://localhost:5173/api/health`
should return `{"status":"ok"}`.

For live data, keep three things running: Docker Desktop with the Wazuh
manager, `python -m app.main`, and `python -m app.ingester` (the API only
serves alerts the ingester has already stored).

## API

| Route | Returns |
|---|---|
| `GET /api/health` | `{"status": "ok"}` |
| `GET /api/devices` | Every device, in the frontend's `Device` shape. `502` with a reason if Wazuh cannot be queried |

`/api/devices` (`app/devices.py`) merges:

- **Windows devices**, live: identity from the Wazuh Server API
  (`GET /agents`), MAC from the agent inventory (`/syscollector`), and the
  last 24 hours of alerts plus `alertCounts` per severity from SQLite.
- **Android devices**, mock data from `app/mock_devices.py`, flagged
  `"mock": true` until Headwind MDM is connected.

Wazuh cannot supply two fields, so the backend sets them: `kind` is always
`laptop` for a Windows agent, and `position` is a fixed map slot per agent.
