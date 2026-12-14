// Devices come from the FastAPI backend: GET /api/devices (see useDevices.ts).
// Each slot's tool (chosen on the Customize page) supplies devices: Windows from Wazuh,
// Android from Headwind MDM, and devices seen only by DNS from AdGuard Home or Pi-hole.
// Placeholder devices are flagged with `mock: true`.
// The shapes match backend/api-contract.md. A field no source provides is null.

/** unknown: a device seen only by DNS, which does not say what kind of device it is. */
export type DeviceKind = 'laptop' | 'phone' | 'unknown'
export type DeviceStatus = 'online' | 'offline'
export type MonitorSource = 'Wazuh agent' | 'Headwind MDM' | 'DNS filter only'

/** How a reviewed item shows on a device page (see backend/app/reviews.py). */
export type ReviewTag = 'watching' | 'flagged' | 'back' | null

export interface SecurityAlert {
  id: string
  time: string // HH:mm, local
  timestamp?: string // ISO 8601; on the device page's alert list
  level: number // Wazuh rule level 0–15 — severity comes from here, never from the AI
  ruleId: string
  description: string
  review: ReviewTag
  /**
   * Set when this line stands for a vulnerable package: all its CVE alerts in one line
   * ("pillow 12.2.0: 55 known vulnerabilities"), at the level of the worst CVE.
   * The package name and version come from the device: show them as plain text only.
   */
  group?: { package: string; version: string; vulnerabilities: number; alerts: number } | null
}

export interface Device {
  id: string
  name: string
  kind: DeviceKind
  os: string | null
  ip: string | null
  mac: string | null
  status: DeviceStatus
  source: MonitorSource
  agentId?: string
  lastSeen: string
  /** Position on the map, in % of the map area. */
  position: { x: number; y: number }
  /** Open Wazuh alerts from the last 24 hours, flagged first then newest; empty for Headwind devices. */
  alerts: SecurityAlert[]
  /** Last 24 hours, open items only, per severity: Wazuh alerts or posture events, plus the device's DNS events. */
  alertCounts: { low: number; medium: number; high: number }
  /** True while the device is placeholder data rather than a live source. */
  mock: boolean
  /** Items from the last 24 hours the user hid after review; not in `alerts` or `alertCounts`. */
  hiddenCount: number
  /** Id of this device's DNS activity (GET /api/devices/{networkId}/network), or null if there is none. */
  networkId: string | null
}

/** Time ranges of a device's alert list; each includes the shorter ones. */
export const ALERT_RANGES = [['24h', '24 hours'], ['3d', '3 days'], ['7d', '7 days'], ['30d', '30 days']] as const
export type AlertRange = (typeof ALERT_RANGES)[number][0]

/** A device's open alerts for one range and the chosen severities, from GET /api/devices/{id}/alerts. */
export interface DeviceAlerts {
  range: AlertRange
  /** Every severity in the range, so the page can say how many the filter leaves out. */
  counts: { low: number; medium: number; high: number }
  hidden: number
  /** Lines of the chosen severities; `alerts` holds at most 200 of them. */
  total: number
  alerts: SecurityAlert[]
}

/** One DNS event, e.g. a blocked dangerous site. */
export interface NetworkEvent {
  id: number
  time: string // HH:mm, local
  timestamp: string
  eventType: string
  ruleId: string
  level: number // fixed per event type in the backend, never from the AI
  severity: Severity
  /** Fixed template, but may contain a domain name: untrusted text. */
  summary: string
  /** How many times it happened within the hour. */
  count: number
  review: ReviewTag
}

/** A device's DNS activity from GET /api/devices/{networkId}/network. */
export interface DeviceNetwork {
  name: string | null
  addresses: string[]
  firstSeen: string | null
  lastSeen: string | null
  /** The filter asked for; null when the request gave no range (all stored events). */
  range: AlertRange | null
  /** Every severity in the range, so the page can say how many the filter leaves out. */
  counts: { low: number; medium: number; high: number }
  /** Events of the chosen severities; `events` holds at most 200 of them. */
  total: number
  events: NetworkEvent[]
  hiddenCount: number
}

export const HOME = {
  name: 'Home',
  ip: '100.70.252.96', // this laptop's Tailscale address, where Wazuh and Headwind run
  subnet: '100.70.0.0/16',
  network: 'HOME',
}

export type Severity = 'low' | 'medium' | 'high'

export interface PostureEvent {
  id: number
  time: string // HH:mm, local
  timestamp: string
  eventType: string
  ruleId: string
  level: number // fixed per event type in the backend — never from the AI
  severity: Severity
  /** Fixed template, but may contain a device-supplied package name: untrusted text. */
  summary: string
  review: ReviewTag
}

export interface DevicePosture {
  current: {
    androidVersion: string | null
    patchLevel: string | null
    appCount: number | null
    lastSync: string | null // ISO 8601
    polledAt: string // ISO 8601
  }
  events: PostureEvent[]
  hiddenCount: number
}

/** Show a missing value as a dash rather than inventing one. */
export function show(value: string | number | null | undefined): string {
  return value === null || value === undefined || value === '' ? '—' : String(value)
}

/** The highest severity with at least one event, or 'none'. */
export function topSeverity(counts: Device['alertCounts']): 'none' | Severity {
  if (counts.high) return 'high'
  if (counts.medium) return 'medium'
  if (counts.low) return 'low'
  return 'none'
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
