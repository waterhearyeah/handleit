// The Mitigation page (GET /api/mitigation) and the red alarm for high alerts that need attention.
// The steps are a fixed plan from the backend (MITRE ATT&CK / NIST), never written by the AI.

import { createContext, useContext } from 'react'

export type Stage = 'contain' | 'check' | 'recover'

export interface MitigationStep {
  id: string
  stage: Stage
  text: string
  source: string // e.g. "MITRE ATT&CK M1051 Update Software"
  url: string | null
  done: boolean
}

export interface MitigationItem {
  patternKey: string
  deviceId: string
  deviceName: string
  itemId: string // the newest alert, for Explain
  source: string
  ruleId: string
  description: string
  level: number
  severity: 'high'
  firstSeen: string
  lastSeen: string
  count: number
  /** False until the user picks an outcome after Llama's conclusion (and no newer high alert came). */
  reviewed: boolean
  review: { id: number; outcome: string; status: string; reviewedAt: string } | null
  /** The red alarm: on until reviewed, and for "I'm worried" until every step is ticked. */
  alarm: boolean
  mitre: { tactics: string[]; techniques: { id: string; name: string; url: string }[] }
  steps: MitigationStep[]
  progress: { done: number; total: number }
  activity: { alertsLastHour: number; sameAlertLastHour: number }
  timeline: { id: string; time: string; timestamp: string; ruleId: string; level: number; severity: string; description: string }[]
}

/** A high alert that raises the alarm, in short form: what makes the Mitigation link glow. */
export interface HighAlert {
  patternKey: string
  deviceId: string
  deviceName: string
  description: string
  lastSeen: string
}

export interface MitigationData {
  items: MitigationItem[]
  alarms: HighAlert[]
}

/** Tick or untick one step of a plan. */
export async function setStep(patternKey: string, stepId: string, done: boolean): Promise<void> {
  const res = await fetch('/api/mitigation/steps', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ patternKey, stepId, done }),
  })
  if (!res.ok) {
    const data = await res.json().catch(() => null)
    throw new Error(data?.detail ?? `The backend answered with HTTP ${res.status}.`)
  }
}

export type PopupPermission = NotificationPermission | 'unsupported'

interface HighAlertsState {
  alarms: HighAlert[]
  /** Check again now (after a review or a ticked step), instead of waiting for the next poll. */
  reload: () => void
  popups: PopupPermission
  enablePopups: () => void
}

export const HighAlertsContext = createContext<HighAlertsState>({
  alarms: [],
  reload: () => {},
  popups: 'unsupported',
  enablePopups: () => {},
})

/** The high alerts that raise the alarm, shared by the nav glow, the map arrows and the Mitigation page. */
export function useHighAlerts(): HighAlertsState {
  return useContext(HighAlertsContext)
}
