# handleit API contract

All routes are served by the FastAPI backend on `127.0.0.1:8000`; the Vite
dev server forwards `/api/*` to it. Responses are JSON. A field that no
source provides is `null`, never an invented value; the UI shows "—".

## `GET /api/health`

`200` → `{"status": "ok"}`

## `GET /api/devices`

`200` → `Device[]`, in this order: Windows devices (Wazuh), Android devices
(Headwind MDM).

If Wazuh or Headwind is unreachable, that source's devices are left out and
the reason is written to the server log. `502` with `{"detail": "..."}` only
when both are unreachable.

```ts
interface Device {
  id: string                 // "agent-001" (Wazuh), "hw-realphone" (Headwind)
  name: string
  kind: 'laptop' | 'phone'
  os: string | null
  ip: string | null          // null for Headwind: it does not report the LAN IP
  mac: string | null         // null for Headwind, and for Wazuh agents without inventory
  status: 'online' | 'offline'
  source: 'Wazuh agent' | 'Headwind MDM' | 'DNS filter only'
  agentId?: string           // Wazuh agent id; Windows devices only
  lastSeen: string           // "Now", "5 min ago", "3 h ago", "2 d ago" or "Never"
  position: { x: number; y: number }   // % of the map area; assigned by the backend
  alerts: SecurityAlert[]    // Wazuh alerts, last 24 h, newest first; [] for Headwind devices
  alertCounts: { low: number; medium: number; high: number }
                             // last 24 h, open items only: Wazuh alerts, or posture events
  hiddenCount: number        // last 24 h items the user hid after review (not in alerts/alertCounts)
  mock: boolean              // true for placeholder data; every device is real for now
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
a local Llama (Ollama). Explanations are cached: one per device and Wazuh
rule (every alert of the same rule on a device shares it), or one per posture
event. Llama is only asked when nothing is cached or `refresh` is true; that
can take a minute on a CPU.

Request: `{ "deviceId": "agent-002", "itemId": "<Wazuh alert id or posture event id>", "refresh": false }`

`200` → `Explanation`. `404` if the device has no such alert or event.
`503` with a reason if Ollama is not running, too slow, or answered in the
wrong shape twice.

```ts
interface Explanation {
  id: number                 // send answers to this id
  deviceId: string
  itemId: string
  facts: {                   // counted by the backend, never by the AI
    source: string           // "Wazuh" or "Headwind MDM"
    ruleId: string
    level: number
    severity: 'low' | 'medium' | 'high'   // from the rule level; the AI never sets it
    countLast24h: number
    countLast7d: number
    countTotal: number
    countOtherDevices7d: number | null    // null for posture events
    firstSeen: string | null
    lastSeen: string | null
  }
  explanation: {             // AI-written text: display as plain text only
    summary: string
    whyItRepeats: string
    possibleReasons: string[]   // up to 3, most likely first
    harm: string
    questions: string[]         // 1-3 yes/no questions for the user
    nextSteps: string[]
  }
  answers: ('yes' | 'no' | 'not_sure')[] | null
  conclusion: { summary: string; nextSteps: string[] } | null
  model: string              // e.g. "llama3.2:3b"
  createdAt: string          // ISO 8601 UTC
  cached: boolean
  review: Review | null      // the user's decision for this pattern, if made
}
```

## `POST /api/explanations/{id}/answers`

Request: `{ "deviceId": "agent-002", "answers": ["yes", "no", "not_sure"] }`,
one answer per question. Stores the answers and asks Llama for a conclusion.

`200` → the updated `Explanation`, with `answers` and `conclusion` filled.
`400` if the number or values of the answers are wrong, `404` for an unknown
explanation or one that belongs to another device, `503` as above.

## Reviews

After Llama's conclusion the user picks an outcome for the pattern the
explanation covers (one Wazuh rule on one device, or one posture event).
Only the current decision is kept per pattern. Severity is never changed.

| Outcome | Effect |
|---|---|
| `hidden` | Left out of device lists and counts. A hidden Wazuh rule comes back (`status: "came_back"`) when its new alerts in the last 24 h exceed 3x its daily average over the 7 days before hiding, or any new alert is level 12+. Then only the new alerts show, tagged `back`. A hidden posture event stays hidden. |
| `watching` | Stays, tagged `watching`. |
| `flagged` | Stays, tagged `flagged` and listed first. Llama also writes `worriedSteps`. |

### `POST /api/reviews`

Request: `{ "deviceId": "agent-002", "explanationId": 12, "outcome": "hidden" }`

`200` → `Review`, plus `stepsError: string | null` (set when Llama could not
write the steps for a flag; the flag is still saved). `400` for an unknown
outcome or an explanation without a conclusion yet, `404` for an unknown
explanation or another device's.

### `POST /api/reviews/{id}/steps`

Request: `{ "deviceId": "agent-002" }`. Asks Llama again for a flagged
review's steps. `200` → `Review` with `stepsError: null`; `400` if the review
is not flagged; `503` if Ollama fails.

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
  conclusion: { summary: string; nextSteps: string[] } | null
  worriedSteps: { steps: string[]; getHelp: string } | null   // flagged only; AI-written text
}
```
