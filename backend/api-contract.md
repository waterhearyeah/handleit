# handleit API contract

All routes are served by the FastAPI backend on `127.0.0.1:8000`; the Vite
dev server forwards `/api/*` to it. Responses are JSON. A field that no
source provides is `null`, never an invented value; the UI shows "—".

## `GET /api/health`

`200` → `{"status": "ok"}`

## `GET /api/devices`

`200` → `Device[]` from the active sources, in slot order: host (Wazuh),
mobile (Headwind MDM), network (AdGuard Home or Pi-hole; DNS devices that share a name with a host or mobile device are left out). The sources are chosen with
`HOST_SOURCE`, `MOBILE_SOURCE` and `NETWORK_SOURCE` in `.env`.

If a source is unreachable, its devices are left out and the reason is
written to the server log. `502` with `{"detail": "..."}` only when every
active source is unreachable. `[]` if every slot is set to `none`.

```ts
interface Device {
  id: string                 // "agent-001" (Wazuh), "hw-realphone" (Headwind)
  name: string
  kind: 'laptop' | 'phone' | 'unknown'   // unknown: a device seen only by DNS
  os: string | null
  ip: string | null          // Wazuh: the Tailscale address (100.64.0.0/10) from the agent's inventory,
                             // else the Tailscale address the DNS server sees for it, else the address
                             // the agent registered from; null for Headwind
  mac: string | null         // null for Headwind, and for Wazuh agents without inventory
  status: 'online' | 'offline'
  source: 'Wazuh agent' | 'Headwind MDM' | 'DNS filter only'   // DNS filter only: from AdGuard Home or Pi-hole
  agentId?: string           // Wazuh agent id; Windows devices only
  lastSeen: string           // "Now", "5 min ago", "3 h ago", "2 d ago" or "Never"
  position: { x: number; y: number }   // % of the map area; assigned by the backend
  alerts: SecurityAlert[]    // Wazuh alerts, last 24 h, newest first; [] for Headwind devices
  alertCounts: { low: number; medium: number; high: number }
                             // last 24 h, open items only: alert lines (a package counts once), or posture events
  hiddenCount: number        // last 24 h items the user hid after review (not in alerts/alertCounts)
  mock: boolean              // true for placeholder data; every device is real for now
  networkId: string | null   // id of its DNS activity (GET /api/devices/{networkId}/network); null if none
}

interface SecurityAlert {
  id: string                 // Wazuh alert id (for a package: its newest alert)
  time: string               // HH:mm, server local time
  level: number              // Wazuh rule level 0-15 (for a package: its worst CVE)
  ruleId: string
  description: string        // for a package: "pillow 12.2.0: 55 known vulnerabilities"
  review: 'watching' | 'flagged' | 'back' | null   // see Reviews; flagged ones come first
  group: {                   // set when the line stands for a vulnerable package, else null
    package: string          // from the device: plain text only
    version: string
    vulnerabilities: number  // distinct CVEs
    alerts: number           // its alerts in the last 24 h (each scan repeats every CVE)
  } | null
}
```

A vulnerable package's alerts make one line per device, package and version
(see "Alert groups" in the README); every other alert is its own line.

Android online/offline: `online` when Headwind's last update is within
`HEADWIND_OFFLINE_MINUTES` (default 15).

## `GET /api/alerts?device_id=&severity=&limit=`

Stored Wazuh alerts, newest first. All filters are optional: `device_id`
(`agent-...` only; phones have posture events instead), `severity` (`low`,
`medium`, `high`, from `rule.level`), `limit` (1-1000, default 200). Hidden
alerts are included, tagged `review: "hidden"`. Alerts of the manager itself
come as `deviceId: "agent-000"`. `400` for a bad filter.

`200` → `StoredAlert[]`

```ts
interface StoredAlert extends SecurityAlert {   // SecurityAlert, see GET /api/devices
  deviceId: string           // "agent-001"
  timestamp: string          // as Wazuh wrote it, e.g. "2026-11-26T02:36:41.120+0000"
  // review may also be 'hidden' here
}
```

## `GET /api/devices/{id}/alerts?range=&severity=`

A Windows device's open alert lines for its page (same lines as `alerts` in
`GET /api/devices`, plus an ISO `timestamp`). `range` is `24h` (default), `3d`,
`7d` or `30d`; each includes the shorter ones. `severity` is a comma list of
`high`, `medium`, `low` (default all three; the page starts with `high,medium`).

```json
{ "range": "7d", "counts": { "high": 4, "medium": 29, "low": 31214 },
  "hidden": 23, "total": 33, "alerts": [ /* SecurityAlert, at most 200 */ ] }
```

`counts` covers every severity in the range, so the page can say what the
filter leaves out. `alerts` comes flagged first, then high to low, then newest.
`400` for a phone id, an unknown range or an unknown severity.

## `GET /api/devices/{networkId}/network?range=&severity=`

A device's DNS activity, using the device's `networkId` (`dns-<address>`).
Read from SQLite only. `range` (`24h`, `3d`, `7d`, `30d`; all stored events if
left out) and `severity` (comma list, default all three) filter the events as on
`GET /api/devices/{id}/alerts`. `404` for an id that is not a DNS id, `400` for
an unknown range or severity.

`200` →

```ts
interface DeviceNetwork {
  name: string | null        // the DNS server's name for the device
  addresses: string[]        // every address with that name
  firstSeen: string | null   // ISO 8601 UTC
  lastSeen: string | null
  range: '24h' | '3d' | '7d' | '30d' | null
  counts: { low: number; medium: number; high: number }  // every severity in the range
  total: number              // events of the chosen severities
  events: NetworkEvent[]     // those events, flagged first, then high to low, then newest; at most 200
  hiddenCount: number
}

interface NetworkEvent {
  id: number
  time: string               // HH:mm, server local time
  timestamp: string          // ISO 8601 UTC, when it first happened
  eventType: 'dns_blocked_threat' | 'dns_blocked_risky' | 'dns_bypass_attempt'
           | 'dns_new_client' | 'dns_many_failures'
  ruleId: string             // 100210, 100211, 100212, 100201, 100220
  level: number              // fixed per event type
  severity: 'low' | 'medium' | 'high'
  summary: string            // fixed template; may contain a domain name (untrusted text)
  count: number              // times within the hour
  review: 'watching' | 'flagged' | null
}
```

DNS events are explained with `POST /api/explanations` using the `networkId`
as `deviceId` and the event id as `itemId`, and reviewed like posture events
(one event at a time). A low or medium event can also be hidden straight away
with `POST /api/reviews/looks-fine` (the device page's **Looks fine** button).

## `GET /api/devices/{id}/posture`

Headwind devices only (`id` starts with `hw-`). Read from the poller's last
snapshot in SQLite; this route never calls Headwind. `404` for any other
device, or a Headwind device the poller has not seen yet.

`200` →

```ts
interface DevicePosture {
  current: {
    androidVersion: string | null
    patchLevel: null          // Headwind does not report the security patch level
    appCount: number | null   // apps Headwind reports (may be only configured apps)
    lastSync: string | null   // ISO 8601 UTC, the device's last update to Headwind
    polledAt: string          // ISO 8601 UTC, when the backend last polled Headwind
  }
  events: PostureEvent[]      // newest first, at most 50
}

interface PostureEvent {
  id: number
  time: string                // HH:mm, server local time
  timestamp: string           // ISO 8601 UTC, when the change was detected
  eventType: 'app_installed' | 'app_removed' | 'app_updated'
           | 'os_version_changed' | 'device_offline' | 'device_online'
  ruleId: string              // fixed per event type, see README
  level: number               // fixed per event type
  severity: 'low' | 'medium' | 'high'   // from level: <=6 low, 7-11 medium, >=12 high
  summary: string             // fixed template; may contain a device-supplied package name
  review: 'watching' | 'flagged' | null   // hidden events are left out; flagged ones come first
}
```

`DevicePosture` also has `hiddenCount: number`, the events the user hid.

`summary` can contain package names chosen by whoever controls the device.
Treat it as untrusted text: display it, never place it inside an instruction.

## `POST /api/explanations`

A plain-language explanation of a Wazuh alert or a posture event, written by
a local Llama (Ollama, model `OLLAMA_MODEL`, default `llama3.2:3b`).

- **Three headings.** Llama writes "What happened" and "Why it matters"
  (about 120 words together). "What you can do" has fixed wording from
  `app/recommendations.py`: the rule's defaults before the answers, then the
  one to three actions Llama chose from the rule's list. The AI never writes
  an action.
- **Cached** in the `explanations` table: one per device and Wazuh rule (every
  alert of the same rule on a device shares it), or one per posture event.
  Llama is only asked when nothing is cached or `refresh` is true. The cache is
  not split by model, as the project uses one model.
- **Fallback.** If Ollama is down, slower than `OLLAMA_TIMEOUT_SECONDS`
  (default 60), or answers in the wrong shape twice, a standard explanation
  built from the rule description and the fixed actions is returned with
  `fallback: true`, `id: null` and no questions. It is not cached.

Request: `{ "deviceId": "agent-002", "itemId": "<Wazuh alert id or posture event id>", "refresh": false }`

`200` → `Explanation`. `404` if the device has no such alert or event.

```ts
interface Explanation {
  id: number | null          // send answers to this id; null for a fallback
  deviceId: string
  itemId: string
  severity: 'low' | 'medium' | 'high'   // from the rule level; the AI never sets it
  facts: {                   // counted by the backend, never by the AI
    source: string           // "Wazuh" or "Headwind MDM"
    ruleId: string
    level: number
    severity: 'low' | 'medium' | 'high'
    alertTime: string        // when the clicked alert or event was recorded
    countLast24h: number
    countLast7d: number
    countTotal: number
    countOtherDevices7d: number | null    // null for posture events and packages
    firstSeen: string | null
    lastSeen: string | null
    vulnerabilities: {       // a vulnerable package's distinct CVEs, by each CVE's rule level; else null
      total: number; high: number; medium: number; low: number
    } | null
  }
  explanation: {
    whatHappened: string        // AI-written (fixed text for a fallback): plain text only
    whyItMatters: string        // AI-written (fixed text for a fallback): plain text only
    whatYouCanDo: string[]      // fixed wording, never written by the AI
    whatYouCanDoBasis: 'rule' | 'answers'   // the rule's defaults, or chosen by the AI for the answers
    possibleReasons: string[]   // AI-written, up to 3, most likely first; [] for a fallback
    questions: string[]         // AI-written, 1-3 yes/no questions; [] for a fallback
  }
  answers: ('yes' | 'no' | 'not_sure')[] | null
  conclusion: {               // after the answers
    summary: string            // AI-written
    mostLikely: string | null  // one of possibleReasons, or null when the answers do not settle it
    ruledOut: string[]         // possibleReasons the answers rule out
  } | null
  model: string              // e.g. "llama3.2:3b"
  createdAt: string          // ISO 8601 UTC
  generationMs: number | null   // how long Llama took (or took to fail, for a fallback)
  cached: boolean
  fallback: boolean          // true: Llama was unavailable, standard text shown
  review: Review | null      // the user's decision for this pattern, if made
}
```

## `POST /api/explanations/{id}/answers`

Request: `{ "deviceId": "agent-002", "answers": ["yes", "no", "not_sure"] }`,
one answer per question. Stores the answers and asks Llama for a conclusion.
The answers are given to Llama as facts, outside the untrusted data. Llama
marks which reasons they rule out, picks the most likely of the rest, and
chooses actions from the rule's list; a pick that it had just ruled out is
asked again once.

`200` → the updated `Explanation`, with `answers` and `conclusion` filled.
`400` if the number or values of the answers are wrong, `404` for an unknown
explanation or one that belongs to another device, `409` for an explanation
stored in the earlier format (open it again to refresh it), `503` if Ollama
fails or contradicts the answers twice (there is no fallback for a conclusion).

## `POST /api/chat`

Request:

```json
{ "deviceId": "agent-002", "itemId": "1796.12", "question": "Which step should I do first?",
  "history": [{ "question": "What is pillow?", "answer": "Pillow is a library for pictures." }] }
```

The user's own question (up to 500 characters), from the Mitigation page chat.
With `deviceId` and `itemId` it is about that alert or posture event; with
neither it is a general question about all the high alerts on the Mitigation
page (or keeping the home network safe). `history` is the earlier turns about
the same alert (or general), kept by the browser; only the last 4 are used,
each capped at 1000 characters. Nothing is stored.

Llama gets the counted facts and the fixed steps outside the data block: for
one alert its rule facts and its plan (a high Wazuh alert) or the rule's safe
actions; for a general question each of the 10 newest high alerts by number
(rule, level, counts, review state, steps done) and the steps of their plans.
Alert data, descriptions, device names, the earlier explanation and history go
inside the data block.

`200` → `{ answer: string, model: string, generationMs: number, fallback: boolean }`.
`answer` is AI-written plain text, at most about 150 words; with
`fallback: true` it is a fixed message pointing back to the steps (Llama
unavailable). `400` for an empty question or for only one of `deviceId` and
`itemId`, `404` for an unknown item.

## Reviews

After Llama's conclusion the user picks an outcome for the pattern the
explanation covers (one Wazuh rule on one device, or one posture event).
Only the current decision is kept per pattern. Severity is never changed.

| Outcome | Effect |
|---|---|
| `hidden` | Left out of device lists and counts. A hidden Wazuh rule comes back (`status: "came_back"`) when its new alerts in the last 24 h exceed 3x its daily average over the 7 days before hiding, or any new alert is level 12+. Then only the new alerts show, tagged `back`. A hidden posture event stays hidden. |
| `watching` | Stays, tagged `watching`. |
| `flagged` | Stays, tagged `flagged` and listed first, with the fixed `worriedSteps`. |

### `POST /api/reviews`

Request: `{ "deviceId": "agent-002", "explanationId": 12, "outcome": "hidden" }`

`200` → `Review`. `400` for an unknown outcome or an explanation without a
conclusion yet, `404` for an unknown explanation or another device's.
Nothing here calls the AI.

### `POST /api/reviews/looks-fine`

Request: `{ "deviceId": "agent-002", "itemId": "1795.3", "confirmHigh": false }`.
The **Looks fine** button: hides an alert without answering Llama's questions.
The device page offers it for low and medium alerts; the Mitigation page offers
it for high ones after asking the user, and sends `confirmHigh: true`. The review points to the alert's explanation (the cached one, or one
Llama writes now, which can take up to a minute) so the Reviewed page can show
it; its `answers` and `conclusion` are `null`.

Once every step of a high alert's mitigation plan is ticked, the Mitigation page
labels the same button **Settle**. The request is the same: the server checks the
steps itself and saves the review with `settled: true` (otherwise `false`), which
the Reviewed page shows as a **Settled** tag instead of **Hidden**.

`200` → the `Review`, with `outcome: "hidden"`. `400` for a high alert without
`confirmHigh` (it needs the full review or a confirm), `404` for an unknown alert, `503` if Llama is
unavailable and no explanation is stored yet.

### `DELETE /api/reviews/{id}`

"Bring back": forgets the decision, so the items are open again. The
explanation and answers are kept. `204`, or `404` for an unknown review.

### `GET /api/reviews?device_id=&outcome=&severity=`

All three filters are optional. `outcome` filters on the current status:
`hidden`, `watching`, `flagged` or `came_back`. `severity`: `low`, `medium`,
`high`. `200` → `Review[]`, flagged first, then most recently reviewed.
`400` for an unknown filter value.

```ts
interface Review {
  id: number
  deviceId: string
  deviceName: string
  source: 'Wazuh' | 'Headwind MDM'
  ruleId: string
  description: string        // Wazuh rule description, or the posture event summary
  level: number
  severity: 'low' | 'medium' | 'high'   // from the rule level, never from the AI
  outcome: 'hidden' | 'watching' | 'flagged'
  status: 'hidden' | 'watching' | 'flagged' | 'came_back'
  reviewedAt: string         // ISO 8601 UTC
  newSince: number | null    // Wazuh: new alerts of the rule (or new CVEs of the package) since the review
  newLast24h: number | null  // Wazuh: of those, how many in the last 24 h
  comesBackAbove: number | null   // Wazuh rule hidden: the 24 h count that brings it back; null for a package
  newUnit: 'alerts' | 'vulnerabilities' | null   // what newSince counts
  explanationId: number
  itemId: string
  questions: string[]
  answers: ('yes' | 'no' | 'not_sure')[] | null
  conclusion: { summary: string } | null              // AI-written
  whatYouCanDo: string[]                               // fixed wording: chosen for the answers, or the rule's defaults
  worriedSteps: { steps: string[]; getHelp: string } | null   // flagged only; fixed list
}
```

## Sources (Customize page)

Each slot (`host`, `mobile`, `network`) is filled by one tool. The default
comes from `HOST_SOURCE`, `MOBILE_SOURCE` and `NETWORK_SOURCE` in `.env`; a
choice saved here overrides it.

### `GET /api/sources`

`200` → `SlotView[]`, in slot order. Checking each tool's status calls it, so
this can take a few seconds.

```ts
interface SlotView {
  slot: 'host' | 'mobile' | 'network'
  title: string              // "Host security"
  about: string
  current: string            // a tool name, or "none"
  status: { state: 'connected' | 'unreachable' | 'not-used'; text: string }
  options: ToolView[]
}

interface ToolView {          // fixed text from app/sources/catalog.py, never AI-written
  name: string                // e.g. "wazuh", "adguard"
  title: string
  licence: 'open-source' | 'free-tier' | 'subscription'
  licenceNote: string         // e.g. "GPL-2.0, free"
  summary: string
  docs: string                // official documentation link
  guide: string[]             // install steps
  supported: boolean          // true if handleit has an adapter, so it can be chosen
  env: { name: string; set: boolean }[]   // .env settings it needs; values are never sent
}
```

### `PUT /api/sources/{slot}`

Request: `{ "name": "headwind" }`, or `"none"` to leave the slot empty.
Saves the choice, switches the background collectors over, and returns
`SlotView[]` like `GET`. `400` for a tool without an adapter or an unknown
slot.

### `POST /api/sources/{slot}/{name}/ask`

Request: `{ "question": "What is port 53?" }` (up to 500 characters). The
local Llama answers using the tool's fixed install guide as data.

`200` → `{ answer: string, model: string, generationMs: number, fallback: boolean }`.
`answer` is AI-written plain text, at most about 150 words; with
`fallback: true` it is a fixed message pointing to the official
documentation (Llama unavailable). `400` for an empty question, `404` for a
tool not in the catalogue.

## Mitigation

High-severity items (level 12+) from every source, newest first, so every device
follows the same rules: Wazuh alerts, one item per alert group (device and rule,
or device and vulnerable package); Headwind posture events and DNS events, one
item per event. An event item has `deviceId` `hw-<number>` or `dns-<address>`,
`source` `Headwind MDM` or `DNS filter`, `count: 1` and no MITRE data. The map
glows and draws an arrow for each device with an item where `alarm` is true (a
`dns-` id belongs to the device with that `networkId`). Read from the database only, so it works while a source is down. The
steps are a fixed plan (`app/mitigation.py`), never written by the AI.

Which items are listed, and which raise the alarm (`alarm: true`):

| Review | Listed | Alarm |
|---|---|---|
| none (or a newer high alert since; for a package, a new high CVE) | while the newest high alert is under 7 days old | yes |
| `hidden` (Looks fine) | no (it is on the Reviewed page) | no |
| `watching` | for 30 days after the review or the last ticked step | no |
| `flagged` (I'm worried) | yes | until every step is ticked; then like `watching` |

### `GET /api/mitigation`

`200` → `{ items: MitigationItem[], alarms: HighAlert[] }`, newest first.

```ts
interface MitigationItem {
  patternKey: string         // "wazuh:002:60122" or "vuln:002:pillow@12.2.0", same as reviews
  deviceId: string           // "agent-002"
  deviceName: string
  itemId: string             // the newest alert, for POST /api/explanations
  source: 'Wazuh'
  ruleId: string
  description: string        // rule description, or "pillow 12.2.0: 55 known vulnerabilities"
  level: number
  severity: 'high'
  firstSeen: string          // Wazuh timestamps
  lastSeen: string
  count: number              // high alerts of this group in the last 7 days
  reviewed: boolean          // an outcome was chosen and no newer high alert came since
  review: { id: number; outcome: string; status: string; reviewedAt: string } | null
  alarm: boolean             // see the table above
  mitre: { tactics: string[]; techniques: { id: string; name: string; url: string }[] }
  steps: {
    id: string
    stage: 'contain' | 'check' | 'recover'   // listed in this order
    text: string
    source: string           // e.g. "MITRE ATT&CK M1051 Update Software", "NIST SP 800-61 (incident handling)"
    url: string | null
    done: boolean
  }[]
  progress: { done: number; total: number }
  activity: { alertsLastHour: number; sameAlertLastHour: number }
  timeline: { id: string; time: string; timestamp: string; ruleId: string; level: number;
              severity: string; description: string }[]   // the device's alerts within an hour of lastSeen
}

interface HighAlert { patternKey: string; deviceId: string; deviceName: string; description: string; lastSeen: string }
```

### `GET /api/mitigation/summary`

`200` → `{ alarms: HighAlert[] }`: the items with `alarm: true`. What makes the
Mitigation link glow, the map draw arrows and the browser pop up; the
dashboard polls it every 30 seconds.

### `POST /api/mitigation/steps`

Request: `{ "patternKey": "wazuh:002:23506", "stepId": "update", "done": true }`.
`204`; `400` for an unknown step id.

High alerts also change `whatYouCanDo` in explanations and reviews: the three
containment actions always come first, and actions that say no action is
needed are never included.

