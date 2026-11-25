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

## Headwind MDM (Android)

The backend reads Android devices from the Headwind MDM server. It is
read-only: it calls only Headwind's login and device search endpoints.

Fill these in `.env`:

| Variable | Meaning |
|---|---|
| `HEADWIND_URL` | Server address, e.g. `http://<headwind-ip>` (the client adds `/rest`) |
| `HEADWIND_USER` / `HEADWIND_PASSWORD` | A Headwind web panel user; the plain password, the client hashes it |
| `HEADWIND_POLL_SECONDS` | How often devices are polled (default 300) |
| `HEADWIND_OFFLINE_MINUTES` | A device is offline after this long without an update (default 15) |

Check the connection, and save a redacted sample for reference:

```powershell
python -m app.headwind_client                # number, status and last update per device
python -m app.headwind_client --save-sample  # writes samples/headwind_devices.json
```

The sample replaces IMEI, serial, phone number, SIM ids, MAC, Android
device id, public IP and GPS position with `<redacted>`.

### Posture events

Headwind reports what a device looks like now, not what happened. The
poller (`app/headwind_poller.py`) runs inside the API process and, every
`HEADWIND_POLL_SECONDS`, reduces each device to a snapshot (installed apps
with versions, Android version, last sync time, online) and compares it with
the previous snapshot stored in `headwind_snapshots`. Each difference becomes
a `posture_events` row. The first snapshot of a device is a baseline and
gives no events, and a restart never repeats events.

Severity is fixed per event type in `RULES` in `app/posture.py`, never by AI:

| Event | rule_id | level | Severity |
|---|---|---|---|
| app_installed | 100101 | 5 | low |
| app_removed | 100102 | 3 | low |
| app_updated | 100103 | 3 | low |
| os_version_changed | 100110 | 5 | low |
| device_offline (no sync for `HEADWIND_OFFLINE_MINUTES`) | 100130 | 7 | medium |
| device_online | 100131 | 3 | low |

```powershell
python -m app.headwind_poller --once   # poll once without starting the API
```

## API

Full types are in `api-contract.md`.

| Route | Returns |
|---|---|
| `GET /api/health` | `{"status": "ok"}` |
| `GET /api/devices` | Every device, in the frontend's `Device` shape |
| `GET /api/devices/{id}/posture` | A Headwind phone's current posture and recent posture events; `404` for other devices |

`/api/devices` (`app/devices.py`) merges:

- **Windows devices**, live: identity from the Wazuh Server API
  (`GET /agents`), MAC from the agent inventory (`/syscollector`), and the
  last 24 hours of alerts plus `alertCounts` per severity from SQLite.
- **Android devices**, live: identity from Headwind (`kind` "phone",
  `source` "Headwind MDM"), online when the last update is within
  `HEADWIND_OFFLINE_MINUTES`, and `alertCounts` from the last 24 hours of
  posture events. `ip` and `mac` are `null` because Headwind does not send them.

If Wazuh or Headwind is down, its devices are left out and the reason is
logged; the API answers `502` only when both are down.

No source says where a device sits on the map, so `position` is a fixed
slot per device. Wazuh does not report the form factor, so every Windows
agent is a `laptop`.

### How to verify

With the Headwind containers running, start the API and the React app,
then:

```powershell
curl http://localhost:5173/api/devices                       # phones with "source": "Headwind MDM"
curl http://localhost:5173/api/devices/hw-realphone/posture  # current posture and events
```

Open `http://localhost:5173/devices/hw-realphone`: the page shows a
"Device posture" panel. To see an event, change something on a phone (for
example update an app from the configuration), wait for it to sync and for
the next poll, then reload the page.

## AI explanations (Llama)

On a device page, **Explain** next to an alert or posture event asks a local
Llama 3.2 3B (through Ollama) to explain it to a non-technical reader: what it
means, why it keeps showing, possible reasons, how harmful it could be, and
one to three yes/no questions. Answering the questions gives a conclusion.

Set up once:

```powershell
ollama pull llama3.2:3b
```

Ollama must be running (it starts with Windows after installing). The
`OLLAMA_*` settings in `.env` are optional; see `.env.example`.

How it stays safe (`app/explain.py`):

- **Severity never comes from the AI.** The rule level decides it; Llama is
  told the severity is final, its answer has no severity field, and the UI
  shows the rule's severity.
- **Counts are facts, not guesses.** How often an alert appeared is counted
  in SQL and given to Llama.
- **Device text is untrusted.** Alert fields and package names are capped and
  sent only inside a `<data>` block as escaped JSON; the system prompt tells
  Llama never to follow instructions inside it.
- **Fixed answer shape.** Llama must answer a JSON schema; anything else is
  retried once, then rejected. The text is shown as plain text and nothing is
  ever executed from it.
- **Cached.** Explanations are stored in the `explanations` table, one per
  device and rule (or posture event), so Llama runs only on the first click
  or when **Ask again** is pressed.

## Reviewing alerts

After Llama's conclusion, the Explain panel offers three outcomes
(`app/reviews.py`):

- **Looks fine, hide it**: the alert leaves the device page and the map
  counts, and appears on the Reviewed page. For a Wazuh rule, new alerts of
  the same rule stay hidden too, **until they spike**: more new alerts in 24 h
  than 3x the rule's daily average before hiding, or any new level 12+ alert.
  A rule that was rare comes back on its next alert. A hidden posture event
  covers that one event only.
- **Keep watching**: stays, with a Watching tag.
- **I'm worried**: stays, with a Flagged tag at the top, and Llama writes
  concrete steps to check or contain the problem.

Only the current decision is kept per alert pattern; **Bring back** on the
Reviewed page forgets it. The spike rule counts alerts the ingester has
stored, so it only works while `python -m app.ingester` runs.

## Known limitations

- **Plain HTTP to Headwind.** The lab server has no TLS, so the login and
  device data cross the network unencrypted.
- **MD5 login hash.** Headwind's login requires the uppercase MD5 of the
  password. MD5 is Headwind's protocol, not a secure hash; over plain HTTP
  the hash works as well as the password itself.
- **Fields Headwind does not provide:** app display name, install source
  (Play Store or not), security patch level, USB debugging, developer
  options, LAN IP and MAC. The matching events (patch level outdated, USB
  debugging on, developer options on, app installed outside Play Store)
  cannot be raised, and the API returns `null` for these fields.
- **App list may be partial.** Headwind appears to report only the apps in
  the device's configuration, so an app installed outside it may not show
  up as `app_installed`.
- **Polling delay.** Posture events are detected up to
  `HEADWIND_POLL_SECONDS` (default 300 s) after the change, plus the time
  the device takes to sync with Headwind.
- **AI explanations can be wrong.** A 3B model sometimes misnames a Windows
  service or invents a pattern the counts do not show; the panel says so.
  It takes about 40 seconds per answer on the lab laptop's CPU, and loading
  the model needs about 2.5 GB of free RAM.
- **Prompt injection is reduced, not impossible.** Device text is fenced off
  as data, but a small model can still be swayed by it. Because the AI cannot
  change severity or trigger any action, the worst case is a misleading
  explanation.
- **Untrusted text.** Package names and versions come from the device and
  could contain attacker-chosen text. They are capped at 200 characters and
  stored only as data, never placed inside an AI instruction.
