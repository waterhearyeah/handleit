// Mock data for steps 1–4 of the build plan.
// Step 5+ replaces this with `fetch('/api/devices')` from the FastAPI backend,
// which merges Wazuh (Windows), Headwind MDM (Android), the DNS filter and Nmap.
// Keep the shape of `Device` the same and the UI will not need to change.

export type DeviceKind = 'laptop' | 'phone'
export type DeviceStatus = 'online' | 'offline'
export type MonitorSource = 'Wazuh agent' | 'Headwind MDM' | 'DNS filter only'

export interface SecurityAlert {
  id: string
  time: string // HH:mm, local
  level: number // Wazuh rule level 0–15 — severity comes from here, never from the AI
  ruleId: string
  description: string
}

export interface Device {
  id: string
  name: string
  kind: DeviceKind
  os: string
  ip: string
  mac: string
  status: DeviceStatus
  source: MonitorSource
  agentId?: string
  lastSeen: string
  /** Position on the map, in % of the map area. */
  position: { x: number; y: number }
  alerts: SecurityAlert[]
}

export const HOME = {
  name: 'Home',
  ip: '192.168.1.1',
  subnet: '192.168.1.0/24',
  network: 'HOME',
}

export const devices: Device[] = [
  {
    id: 'studio-laptop',
    name: 'Studio laptop',
    kind: 'laptop',
    os: 'Windows 11 Pro',
    ip: '192.168.1.12',
    mac: 'A4:83:E7:2B:91:0C',
    status: 'online',
    source: 'Wazuh agent',
    agentId: '001',
    lastSeen: 'Now',
    position: { x: 22, y: 25 },
    alerts: [
      { id: 'a1', time: '00:41', level: 10, ruleId: '60204', description: 'Multiple Windows logon failures' },
      { id: 'a2', time: '00:40', level: 5, ruleId: '60122', description: 'Logon failure – unknown user or bad password' },
      { id: 'a3', time: '21:07', level: 7, ruleId: '550', description: 'Integrity checksum changed (hosts file)' },
    ],
  },
  {
    id: 'personal-laptop',
    name: 'Personal laptop',
    kind: 'laptop',
    os: 'Windows 11 Home',
    ip: '192.168.1.18',
    mac: '3C:22:FB:10:6E:A1',
    status: 'online',
    source: 'Wazuh agent',
    agentId: '002',
    lastSeen: 'Now',
    position: { x: 78, y: 25 },
    alerts: [
      { id: 'b1', time: '19:12', level: 3, ruleId: '60106', description: 'Windows logon success' },
    ],
  },
  {
    id: 'alex-phone',
    name: "Alex's phone",
    kind: 'phone',
    os: 'Android 14',
    ip: '192.168.1.24',
    mac: '58:CB:52:7D:04:E9',
    status: 'online',
    source: 'Headwind MDM',
    lastSeen: '1 min ago',
    position: { x: 22, y: 76 },
    alerts: [
      { id: 'c1', time: '23:55', level: 8, ruleId: '100210', description: 'Blocked lookup to known phishing domain' },
      { id: 'c2', time: '18:30', level: 7, ruleId: '100120', description: 'USB debugging switched on' },
      { id: 'c3', time: '18:02', level: 5, ruleId: '100101', description: 'New app installed outside Play Store' },
    ],
  },
  {
    id: 'guest-phone',
    name: 'Guest phone',
    kind: 'phone',
    os: 'Android 12',
    ip: '192.168.1.31',
    mac: 'F0:5C:77:A9:3B:12',
    status: 'offline',
    source: 'DNS filter only',
    lastSeen: '2 h ago',
    position: { x: 78, y: 76 },
    alerts: [],
  },
]

export function getDevice(id: string | undefined): Device | undefined {
  return devices.find((d) => d.id === id)
}

export function maxLevel(d: Device): number {
  return d.alerts.reduce((m, a) => Math.max(m, a.level), 0)
}

/** Wazuh levels: 0–6 low, 7–11 medium, 12–15 high. */
export function severity(level: number): 'none' | 'low' | 'medium' | 'high' {
  if (level === 0) return 'none'
  if (level < 7) return 'low'
  if (level < 12) return 'medium'
  return 'high'
}
