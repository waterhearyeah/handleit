import { useState } from 'react'
import type { AlertRange, Severity } from './devices'

export const SEVERITY_ORDER: Severity[] = ['high', 'medium', 'low']
export const RANGE_TEXT: Record<AlertRange, string> = {
  '24h': 'the last 24 hours', '3d': 'the last 3 days', '7d': 'the last 7 days', '30d': 'the last 30 days',
}

export interface AlertFilter {
  range: AlertRange
  setRange: (range: AlertRange) => void
  chosen: Severity[]
  toggle: (severity: Severity) => void
}

/** Filter state for an alert list: the last 24 hours, high and medium (low starts filtered out). */
export function useAlertFilter(): AlertFilter {
  const [range, setRange] = useState<AlertRange>('24h')
  const [chosen, setChosen] = useState<Severity[]>(['high', 'medium'])
  function toggle(sev: Severity) {
    setChosen((now) => (now.includes(sev) ? now.filter((s) => s !== sev) : SEVERITY_ORDER.filter((s) => s === sev || now.includes(s))))
  }
  return { range, setRange, chosen, toggle }
}

/** "13:05" for today, "Dec 9, 13:05" for an earlier day. */
export function alertTime(timestamp: string | undefined, fallback: string): string {
  if (!timestamp) return fallback
  const t = new Date(timestamp)
  if (t.toDateString() === new Date().toDateString()) return fallback
  return t.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false })
}
