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
  ip: string | null          // null for Headwind: it does not report the LAN IP
  mac: string | null         // null for Headwind, and for Wazuh agents without inventory
  status: 'online' | 'offline'
  source: 'Wazuh agent' | 'Headwind MDM' | 'DNS filter only'   // DNS filter only: from AdGuard Home or Pi-hole
  agentId?: string           // Wazuh agent id; Windows devices only
  lastSeen: string           // "Now", "5 min ago", "3 h ago", "2 d ago" or "Never"
  position: { x: number; y: number }   // % of the map area; assigned by the backend
  alerts: SecurityAlert[]    // Wazuh alerts, last 24 h, newest first; [] for Headwind devices
  alertCounts: { low: number; medium: number; high: number }
                             // last 24 h, open items only: Wazuh alerts, or posture events
  hiddenCount: number        // last 24 h items the user hid after review (not in alerts/alertCounts)
  mock: boolean              // true for placeholder data; every device is real for now
  networkId: string | null   // id of its DNS activity (GET /api/devices/{networkId}/network); null if none
}

interface SecurityAlert {
  id: string                 // Wazuh alert id
  time: string               // HH:mm, server local time
  level: number              // Wazuh rule level 0-15
  ruleId: string
  description: string
  review: 'watching' | 'flagged' | 'back' | null   // see Reviews; flagged ones come first
}
```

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

## `GET /api/devices/{networkId}/network`

A device's DNS activity, using the device's `networkId` (`dns-<address>`).
Read from SQLite only. `404` for an id that is not a DNS id.

`200` →

```ts
interface DeviceNetwork {
  name: string | null        // the DNS server's name for the device
  addresses: string[]        // every address with that name
  firstSeen: string | null   // ISO 8601 UTC
  lastSeen: string | null
  events: NetworkEvent[]     // open events, flagged first, then newest; at most 50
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
(one event at a time).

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
  (about 120 words together). "What you can do" is a fixed list per rule ID
  from `app/recommendations.py`, never written by the AI.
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
    countOtherDevices7d: number | null    // null for posture events
    firstSeen: string | null
    lastSeen: string | null
  }
  explanation: {
    whatHappened: string        // AI-written (fixed text for a fallback): plain text only
    whyItMatters: string        // AI-written (fixed text for a fallback): plain text only
    whatYouCanDo: string[]      // fixed list for the rule, never from the AI
    possibleReasons: string[]   // AI-written, up to 3, most likely first; [] for a fallback
    questions: string[]         // AI-written, 1-3 yes/no questions; [] for a fallback
  }
  answers: ('yes' | 'no' | 'not_sure')[] | null
  conclusion: { summary: string } | null   // AI-written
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

`200` → the updated `Explanation`, with `answers` and `conclusion` filled.
`400` if the number or values of the answers are wrong, `404` for an unknown
explanation or one that belongs to another device, `409` for an explanation
stored in the earlier format (open it again to refresh it), `503` if Ollama
fails (there is no fallback for a conclusion).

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
  newSince: number | null    // Wazuh: new alerts of the rule since the review
  newLast24h: number | null  // Wazuh: of those, how many in the last 24 h
  comesBackAbove: number | null   // Wazuh hidden: the 24 h count that brings it back
  explanationId: number
  itemId: string
  questions: string[]
  answers: ('yes' | 'no' | 'not_sure')[] | null
  conclusion: { summary: string } | null              // AI-written
  whatYouCanDo: string[]                               // fixed list for the rule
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

