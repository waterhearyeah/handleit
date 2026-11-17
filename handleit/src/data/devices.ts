// Devices come from the FastAPI backend: GET /api/devices (see useDevices.ts).
// Windows devices are live from Wazuh; Android devices are still mock data,
// served by the backend and flagged with `mock: true`.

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
  /** Alerts from the last 24 hours, newest first. */
  alerts: SecurityAlert[]
  /** Number of alerts in the last 24 hours, per severity. */
  alertCounts: { low: number; medium: number; high: number }
  /** True while the device is placeholder data rather than a live source. */
  mock: boolean
}

export const HOME = {
  name: 'Home',
  ip: '192.168.1.1',
  subnet: '192.168.1.0/24',
  network: 'HOME',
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
