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
                             // last 24 h: Wazuh alerts, or posture events for Headwind devices
  mock: boolean              // true for placeholder data; every device is real for now
}

interface SecurityAlert {
  id: string                 // Wazuh alert id
  time: string               // HH:mm, server local time
  level: number              // Wazuh rule level 0-15
  ruleId: string
  description: string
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
}
```

`summary` can contain package names chosen by whoever controls the device.
Treat it as untrusted text: display it, never place it inside an instruction.
