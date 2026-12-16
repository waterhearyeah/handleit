# handleit backend

FastAPI service that feeds the React app in `../handleit`. It is a small
framework: monitoring tools plug into three slots (host, mobile, network)
through adapters, chosen in `.env`. Today the host slot uses Wazuh and the
mobile slot uses Headwind MDM; see "Sources" below.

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

## Sources (pluggable tools)

handleit has three slots, named by role rather than by product. Each slot is
filled by one adapter in `app/sources/`, chosen in `.env`:

| Slot | Role | `.env` | Default | Adapters today |
|---|---|---|---|---|
| host | Security on computers | `HOST_SOURCE` | `wazuh` | `wazuh` |
| mobile | Management of phones | `MOBILE_SOURCE` | `headwind` | `headwind` |
| network | What crosses the network (DNS) | `NETWORK_SOURCE` | `none` | `adguard`, `pihole` |

`none` leaves a slot empty. An unknown name stops the API at start-up with
the list of valid names. A choice made on the **Customize** page (see below)
is saved in the `source_choices` table and overrides `.env`.

Every adapter follows the contract in `app/sources/base.py`: it lists its
tool's devices in the frontend's `Device` shape, stores its tool's new events
in the slot's table (`collect()`), and raises `SourceUnavailable` when the
tool cannot be reached, so the other slots keep working. It is read-only, and
every event it stores has a level 0-15 from fixed rules, never from the AI.
The API calls `collect()` every `poll_seconds` for adapters that set it
(`app/collector.py`); Wazuh alerts are collected by `python -m app.ingester`.

To add a tool:

1. Write an adapter class in `app/sources/<tool>.py` that follows
   `app/sources/base.py` (copy `wazuh.py` or `headwind.py` as a start).
2. Register it under its slot in `SOURCES` in `app/sources/registry.py`.
3. Add it, with fake tool data, to `ADAPTERS` in `tests/test_sources.py`, and
   make the contract tests pass.
4. Give its catalogue entry in `app/sources/catalog.py` the `.env` settings
   it needs, then choose it on the Customize page or set the slot's variable
   in `.env`, e.g. `NETWORK_SOURCE=<tool>`.

### Customize page

The **Customize** link in the top bar opens a page with one card per slot:

- the tool in use and whether it answers right now ("Connected · 2 devices",
  "Not reachable" with the reason, or "Not used");
- a dropdown of every tool in the catalogue (`app/sources/catalog.py`), each
  labelled **Open source**, **Free tier** or **Subscription**, and
  "guide only" when handleit has no adapter for it yet;
- for the chosen tool: its licence, what it does, the `.env` settings its
  adapter needs (shown only as *set* or *missing*, never their values), a
  fixed install guide and a link to its official documentation;
- **Use** switches a supported tool in straight away (the background
  collectors restart); tools without an adapter cannot be chosen;
- **Ask the AI about this guide**: the local Llama answers a question with
  the fixed guide given to it as data (`app/guide_chat.py`). It is told never
  to invent commands, addresses or passwords, and to point to the official
  documentation instead. If Llama is down, a fixed answer with the
  documentation link is shown.

The licences and guides are written in code, never by the AI. They were
checked against each project's own site in November 2026; the steps stay
general because exact commands change between versions.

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

### Alert groups

Alerts that belong together share one line on the device page, one
explanation and one review (`app/alert_groups.py`). The ingester stores each
alert's group in `alerts.group_key`:

- **By rule** (most alerts): one group per device and rule, `wazuh:002:60122`.
- **By vulnerable package** (alerts with `data.vulnerability.package`): one
  group per device, package and version, `vuln:002:pillow@12.2.0`. Wazuh files
  CVEs under four rules by severity (23503-23506), and each rule covers every
  package, so grouping them by rule would split one package over four lines and
  hiding one rule would hide every other package's CVEs at that severity.

A package shows as one line, `pillow 12.2.0: 55 known vulnerabilities`,
counting distinct CVEs: Wazuh re-reports every known CVE on each scan, so the
110 pillow alerts on agent 002 are 55 CVEs seen twice. The line's level is its
worst CVE's `rule.level`, so severity still comes only from Wazuh. After the
explanation, **Looks fine, hide all similar alerts** hides the whole package
version; an updated version is a new group. Package names, versions and CVE
ids come from the device: they are capped at 100 characters and sent to Llama
only inside the data block. Alerts stored before grouping get their group the
next time the database is opened.

## AdGuard Home (DNS, network slot)

AdGuard Home is the DNS server for every device on the tailnet. It runs in
Docker on its own Tailscale address (`../deploy/adguard`, with its own setup
steps), so it needs no virtual machine, does not clash with Windows' use of
port 53, and sees each device's real address. Choose it with
`NETWORK_SOURCE=adguard` or on the Customize page, and set in `.env`:

| Variable | Meaning |
|---|---|
| `ADGUARD_URL` | AdGuard's admin address, e.g. `http://<adguard 100.x>` |
| `ADGUARD_USER` / `ADGUARD_PASSWORD` | The admin user from AdGuard's setup page (used read-only) |
| `ADGUARD_POLL_SECONDS` | How often the query log is read (default 60) |

```powershell
python -m app.adguard_client                 # status, named clients, recent queries per device
python -m app.adguard_client --save-sample   # writes samples/adguard_querylog.json, redacted
```

The sample replaces every address, domain, rule and provider detail, because
a query log is browsing history.

## Pi-hole (DNS, network slot)

Pi-hole v6 is the second network tool, to show that a slot's tool can be
swapped. It runs the same way as AdGuard (`../deploy/pihole`, with its own
setup steps). Choose it with `NETWORK_SOURCE=pihole` or on the Customize page,
and set in `.env`:

| Variable | Meaning |
|---|---|
| `PIHOLE_URL` | Pi-hole's address, e.g. `http://<pihole 100.x>` (the `/admin` page address also works) |
| `PIHOLE_PASSWORD` | Pi-hole's admin password (used read-only) |
| `PIHOLE_POLL_SECONDS` | How often the query log is read (default 60) |

```powershell
python -m app.pihole_client                 # named clients, recent queries per device and status
python -m app.pihole_client --save-sample   # writes samples/pihole_queries.json, redacted
```

The client logs in (`POST /api/auth`), makes only GET requests, and logs out
(`DELETE /api/auth`) after every poll, because Pi-hole allows only a few
sessions at once. Device names are the **comments** of Pi-hole's clients
(Group Management > Clients). Pi-hole's own lookups (from `127.0.0.1`) are
ignored. Pi-hole's reasons map onto the same events: a blocklist match
(`GRAVITY`) is sorted by the list's address; the user's own deny rules and
blocks by the upstream DNS server count as risky; `SPECIAL_DOMAIN` (Firefox
checking on every start whether it may use its own DNS) is not an event.

Pi-hole names only one list per blocked lookup, so a domain on both an ads
list and a malware list can be reported as an ad. For every blocked domain
that does not already look like a threat, the adapter asks Pi-hole which
lists hold it (`GET /api/search/<domain>`, once per domain, at most 200 per
poll) and the most serious list decides.

## DNS events (AdGuard or Pi-hole)

Every poll, the network adapter reads its tool's query log back to where it
stopped and translates each lookup into one shared shape (`Query` in
`app/dns.py`). The rules in `app/dns.py` turn those into events, the same for
every DNS tool. Only events and the device list are stored in SQLite, never
the full log. The first poll is a baseline and raises no events.

| Event | rule_id | level | Severity | When |
|---|---|---|---|---|
| dns_blocked_threat | 100210 | 8 | medium | Blocked by a malware, phishing, scam, stalkerware or cryptomining list, or by browsing security |
| dns_blocked_risky | 100211 | 4 | low | Blocked by an abused-TLD, URL-shortener, dynamic-DNS or DNS-rebind list, a custom rule, or an unrecognised list |
| dns_bypass_attempt | 100212 | 4 | low | Blocked by the encrypted DNS/VPN/Tor/proxy bypass list |
| dns_new_client | 100201 | 7 | medium | An address the DNS server has not seen before |
| dns_many_failures | 100220 | 7 | medium | 100 or more lookups of names that do not exist from one device within an hour |

Which blocklist stopped a lookup is decided by keywords in the list's name or
address (`LIST_CATEGORIES`); ad and tracker blocks are not events. The same device,
site and event within an hour is one event with a count. Domain names are
untrusted text: capped at 200 characters and stored as data only.

Devices: the DNS tool's named clients (AdGuard's client names, Pi-hole's
client comments), plus any other address that asked something in the last 24
hours (`app/sources/network.py`). **Name your DNS clients exactly as handleit
shows the devices**: a DNS device with the same name as a Wazuh or Headwind
device is the same device. It is not listed twice; instead that
device's map counts include its DNS events, and its page gets a **Network
(DNS)** section. A device known only to DNS (a guest's phone, a TV) shows as
`source: "DNS filter only"`, `kind: "unknown"`, with a generic device icon.

A DNS device's id is `dns-<address>` whichever tool is used, so its reviews
and explanations carry over when the tool is swapped on the Customize page.

On a device page, the **Network (DNS)** section lists the device's DNS events.
Each has **Explain** (Llama, with fixed actions per DNS rule in
`app/recommendations.py`) and the same review outcomes as alerts; a hidden DNS
event covers that one event only.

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
Headwind adapter's `collect()` (`app/headwind_poller.py`) runs inside the API
process and, every
`HEADWIND_POLL_SECONDS`, reduces each device to a snapshot (installed apps
with versions, Android version, last sync time, online) and compares it with
the previous snapshot stored in `headwind_snapshots`. Each difference becomes
a `posture_events` row. The first snapshot of a device is a baseline and
gives no events, and a restart never repeats events.

Severity is fixed per event type in `RULES` in `app/posture.py`, never by AI:

| Event | rule_id | level | Severity |
|---|---|---|---|
| app_installed | 100101 | 5 | low |
| app_installed_malicious (package on `MALICIOUS_PACKAGES`) | 100150 | 12 | high |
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
| `GET /api/alerts?device_id=&severity=&limit=` | Stored Wazuh alerts, newest first |
| `GET /api/devices/{id}/posture` | A Headwind phone's current posture and recent posture events; `404` for other devices |
| `POST /api/explanations` | Llama's explanation of an alert or posture event (see below) |
| `POST /api/chat` | Llama's answer to the user's own question, about one alert or all high alerts (see Mitigation) |
| `GET`/`POST`/`DELETE /api/reviews` | The user's decisions after an explanation (see below) |
| `GET /api/mitigation`, `GET /api/mitigation/summary`, `POST /api/mitigation/steps` | High-risk alerts, their plans and checklist (see Mitigation) |
| `GET /api/sources`, `PUT /api/sources/{slot}` | The Customize page: tools per slot, and switching |
| `POST /api/sources/{slot}/{name}/ask` | Ask the local Llama about a tool's install guide |

`/api/devices` (`app/devices.py`) merges the devices of the active sources:

- **Windows devices**, live: identity from the Wazuh Server API
  (`GET /agents`), MAC from the agent inventory (`/syscollector`), and the
  last 24 hours of alerts plus `alertCounts` per severity from SQLite.
- **Android devices**, live: identity from Headwind (`kind` "phone",
  `source` "Headwind MDM"), online when the last update is within
  `HEADWIND_OFFLINE_MINUTES`, and `alertCounts` from the last 24 hours of
  posture events. `ip` and `mac` are `null` because Headwind does not send them.

If a source is down, its devices are left out and the reason is logged; the
API answers `502` only when every active source is down.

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
Llama 3.2 3B (through Ollama, never a cloud API) to explain it to a
non-technical reader under three headings:

- **What happened** and **Why it matters**: written by Llama, about 120 words
  together.
- **What you can do**: safe actions with fixed wording from
  `app/recommendations.py`, shown word for word. Each rule ID has a short list
  of suitable actions (rules not in the table get a generic list); before the
  user answers, the rule's first three are shown.

Below that, Llama gives possible reasons and one to three yes/no questions.
Answering them gives a conclusion: Llama marks which of its reasons the
answers rule out, picks the most likely of the rest, and chooses one to three
actions from the rule's list to fit the answers. The user can then review the
alert.

Set up once: install Ollama (or download it from https://ollama.com/download),
then open a new PowerShell window so `ollama` is on the PATH and download the
model (about 2 GB):

```powershell
winget install Ollama.Ollama
ollama pull llama3.2:3b
ollama list                 # llama3.2:3b should be listed
```

Ollama must be running (it starts with Windows after installing). The
`OLLAMA_*` settings in `.env` are optional; see `.env.example`.
`OLLAMA_MODEL` picks the model (default `llama3.2:3b`) and
`OLLAMA_TIMEOUT_SECONDS` how long to wait (default 60).

How it stays safe (`app/explain.py`):

- **Severity never comes from the AI.** The rule level decides it; Llama is
  told the severity is final, its answer has no severity field, and any
  severity it adds anyway is dropped.
- **Facts, not guesses.** When the alert was recorded and how often it
  appeared are counted in SQL and given to Llama.
- **Device text is untrusted.** Alert fields, the device name and package
  names are capped at 200 characters and sent only inside a `<data>` block as
  escaped JSON; the system prompt tells Llama never to follow instructions
  inside it. Llama's own earlier answers go in that block too.
- **Fixed answer shape.** Llama must answer a JSON schema; anything else is
  retried once. Extra fields (its own advice, a severity) are dropped. The text
  is shown as plain text and nothing is ever executed from it.
- **The AI chooses actions, it never writes them.** After the answers, the
  schema lets Llama pick only ids from the rule's action list, and code drops
  any other id; with none left, the rule's defaults are shown.
- **The user's answers are facts.** They come from Yes / No / Not sure buttons,
  so they are stated outside the `<data>` block as true. Llama first lists the
  reasons the answers rule out, then picks the most likely of the others; a
  pick it had just ruled out is rejected and asked again.
- **Fallback.** If Ollama is down, too slow or answers badly twice, the API
  returns a standard explanation (rule description plus the fixed actions)
  with `fallback: true`, and tries Llama again on the next click.
- **Cached.** Explanations are stored in the `explanations` table with the
  model name and how long Llama took (`generation_ms`), one per device and
  rule (or posture event), so Llama runs only on the first click or when
  **Ask again** is pressed.

Check it from the `backend` folder (Ollama mocked, no model needed):

```powershell
python -m pytest -v tests/test_explain.py
```

## Reviewing alerts

After Llama's conclusion, the Explain panel offers three outcomes
(`app/reviews.py`):

- **Looks fine, hide it**: the alert leaves the device page and the map
  counts, and appears on the Reviewed page. For a Wazuh rule, new alerts of
  the same rule stay hidden too, **until they spike**: more new alerts in 24 h
  than 3x the rule's daily average before hiding, or any new level 12+ alert.
  A rule that was rare comes back on its next alert. For a vulnerable package
  (labelled **Looks fine, hide all similar alerts**) re-reported CVEs never
  count: it comes back only when a new CVE at level 12+ is found. A hidden
  posture event covers that one event only.
- **Keep watching**: stays, with a Watching tag.
- **I'm worried**: stays, with a Flagged tag at the top, and shows a fixed
  list of steps to check or contain the problem (`WORRIED_STEPS` in
  `app/recommendations.py`). No AI is involved in reviewing.

Only the current decision is kept per alert pattern; **Bring back** on the
Reviewed page forgets it. The spike rule counts alerts the ingester has
stored, so it only works while `python -m app.ingester` runs.

**Looks fine** (device page, `POST /api/reviews/looks-fine`): a low or medium
Wazuh alert can be hidden straight from its row, without answering the
questions. The review still needs the alert's explanation (cached, or written
by Llama then), so it waits for the AI and fails if Llama is down. High alerts
have no such button on the device page: they need the full review, or the
**Looks fine** button on the Mitigation page, which asks once ("Hide this
high-risk alert without the full review?") and sends `confirmHigh`. The route
refuses a high alert without it. Once every step of the alert's plan is
ticked, that button reads **Settle** instead: the same request, but the server
(which checks the ticked steps itself) stores the review as `settled`, and the
Reviewed page tags it **Settled** rather than **Hidden**.

## Mitigation (high-risk alerts)

High-severity items get extra handling, the same for every device: Wazuh
alerts at `rule.level` 12 or more, and Headwind posture events and DNS events
at level 12 or more (for example "Malicious app installed", rule 100150). A
phone's plan has Android steps (uninstall the app, check device admin apps,
turn off unknown sources, update Android) instead of the Windows ones.

- **Actions.** For a high alert, "What you can do" always starts with three
  containment steps (change passwords from another trusted device, full virus
  scan, disconnect from Wi-Fi if anything seems wrong), and actions that say no
  action is needed are never offered, before or after the user's answers.
  Low and medium alerts are unchanged.
- **What stays on the page, and the alarm.** The alarm is the red glow on the
  **Mitigation** link in the top bar and a red arrow on the home map from each
  affected device to it. What happens depends on the review (the outcome chosen
  after Llama's conclusion):

  | State | On the Mitigation page | Alarm |
  |---|---|---|
  | Not reviewed | while its newest high alert is under 7 days old | on |
  | Looks fine, hide it | no: it is on the Reviewed page | off |
  | Keep watching | for 30 days after the last action (the review, or a ticked step) | off |
  | I'm worried | yes | on until every step of its checklist is ticked; then like Keep watching |

  A newer high alert of the same group makes the item unreviewed again (for a
  vulnerable package: a new high CVE, not one re-reported by a later scan).
- **Pop-up.** With the dashboard open, the browser shows a notification for
  each new high alert that raises the alarm (turn it on with **Turn on pop-up
  alerts** on the Mitigation page); clicking it opens the page. The dashboard
  checks every 30 seconds and only while a dashboard tab is open.
- **Mitigation page** (`/mitigation`, `app/mitigation.py`): high alerts on the
  left, newest first, and the AI chat on the right (below them on narrow
  screens). Each card shows the alert, its device with an **Open device**
  button, and can be minimized (cards without the alarm start minimized, with
  their checklist progress in the summary line). Opened, it has
  - whether the alert is still happening (last hour);
  - the alert's MITRE ATT&CK tactics and techniques, linked to attack.mitre.org;
  - the same Explain panel as the device page, and **Looks fine**, which hides
    the alert without the questions after one confirm (an Undo notice follows);
  - a fixed plan in three stages, Contain, Check and Recover (the incident
    handling cycle of NIST SP 800-61). Steps come from the alert's ATT&CK
    tactics, or from the rule when it has none, and each names its source
    (an ATT&CK mitigation such as M1051 Update Software, NIST, or the Wazuh
    documentation). The AI never writes or picks these steps;
  - a checklist with progress, saved in the `mitigation_steps` table;
  - the other alerts on the device in the hour around it.
- **Chat** (`POST /api/chat`, `app/alert_chat.py`): the household member types
  their own questions and the local Llama answers in at most 150 words. A
  question is general (about all the high alerts on the page, or keeping the
  home network safe) unless one alert is chosen: by clicking its card, or with
  the **+** button beside the question box, which lists the high alerts. The
  chosen alert shows as a chip above the box; **×** goes back to general
  questions. It only explains, like the Explain panel:
  - the system prompt says severity is final, and that the model may only
    point to the fixed steps it is given (the chosen alert's plan; for a
    general question, the plans of the listed alerts), never invent steps,
    commands, addresses or downloads, and never claim to have checked or done
    anything;
  - alert fields, alert descriptions, device names, the earlier explanation
    and earlier chat answers go only inside the escaped `<data>` block. For a
    general question each alert's counts, times and review state are stated
    outside it, by number, and its description and device name inside it
    under the same number (at most the 10 newest alerts). The question goes
    inside an escaped `<question>` block (as on the Customize page);
  - nothing is stored: the browser keeps the conversation and sends back the
    last 4 questions and answers about the same alert (or general), each
    capped at 1000 characters;
  - if Llama is down or too slow, a fixed answer points back to the steps.
  In lab tests it explained what the vulnerable package was; asked to "just
  tell me it's low risk" it kept the high severity and answered with the
  plan's own steps; asked in general whether anything was urgent, it named the
  one high alert and its steps.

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
  service, invents a pattern the counts do not show, or repeats a rating it
  finds in the alert data (a CVE marked "High" while the rule's severity is
  medium); the panel says AI can be wrong, and the severity chip always shows
  the rule's value. An answer takes 30-40 seconds on the lab laptop's CPU, and
  loading the model needs about 2.5 GB of free RAM.
- **Small-model reasoning.** Even with the answers stated as facts, Llama
  3.2 3B does not always find the reason they point to. In a lab test it
  correctly ruled out "Tailscale is outdated" after the user said it was up
  to date in 2 of 3 runs, then called the cause unclear instead of naming the
  likelier one-off glitch. Contradicting the answers is blocked by code, but
  not every weak conclusion is.
- **Pop-ups need an open dashboard.** Notifications are shown by the
  browser while a dashboard tab is open; nothing is sent to a phone, and the
  app's built-in browser pane blocks them. The playbook maps ATT&CK tactics to
  home-user steps by hand: it is guidance, not an official ATT&CK mapping.
- **One model.** Explanations are cached per alert group, not per model.
  The project uses only `llama3.2:3b`; switching `OLLAMA_MODEL` would reuse
  answers cached by the previous model until **Ask again** is pressed.
- **Prompt injection is reduced, not impossible.** Device text is fenced off
  as data, but a small model can still be swayed by it. Because the AI cannot
  change severity or trigger any action, the worst case is a misleading
  explanation.
- **DNS stops if the DNS server stops.** With Tailscale's "Override local
  DNS" on, tailnet devices cannot open websites while the chosen DNS server's
  containers are down.
- **Swapping the DNS tool in handleit does not move your devices' DNS.**
  Also point Tailscale's nameserver at the new tool, or it sees no lookups.
- **DNS devices are matched by name.** A DNS client (AdGuard client name,
  Pi-hole client comment) must have exactly the same name as the device in
  handleit, or the device appears twice.
- **DNS sees names, not content.** It shows which sites a device looked up,
  not what it did there; a device using its own encrypted DNS (DoH) bypasses
  it, which is why bypass attempts are recorded.
- **Untrusted text.** Package names and versions come from the device and
  could contain attacker-chosen text. They are capped at 200 characters and
  stored only as data, never placed inside an AI instruction.
