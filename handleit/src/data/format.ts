import { useEffect, useState } from 'react'

/** Show an ISO time as local date and time, or a dash. */
export function dateTime(iso: string | null): string {
  return iso ? new Date(iso).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : '—'
}

/** Seconds since `running` became true, so a slow Llama answer does not look frozen. */
export function useElapsed(running: boolean): number {
  const [seconds, setSeconds] = useState(0)
  useEffect(() => {
    if (!running) return
    const start = Date.now()
    const timer = window.setInterval(() => setSeconds(Math.round((Date.now() - start) / 1000)), 1000)
    return () => {
      window.clearInterval(timer)
      setSeconds(0)
    }
  }, [running])
  return seconds
}

/** When a hidden Wazuh rule or vulnerable package comes back, in words; `null` for anything else. */
export function comesBackText(review: {
  status: string
  outcome: string
  newSince: number | null
  newLast24h: number | null
  comesBackAbove: number | null
  newUnit?: 'alerts' | 'vulnerabilities' | null
}): string | null {
  if (review.outcome === 'hidden' && review.newUnit === 'vulnerabilities') {
    if (review.status === 'came_back') return 'It came back: a new high-severity vulnerability was found in this package.'
    const n = review.newSince ?? 0
    return `${n} new vulnerabilit${n === 1 ? 'y' : 'ies'} since you hid it. It comes back on any new high-severity one.`
  }
  if (review.outcome !== 'hidden' || review.comesBackAbove === null) return null
  if (review.status === 'came_back') {
    return `It came back: ${review.newLast24h} new in the last 24 hours, more than its usual pattern allows.`
  }
  // The backend brings it back when the 24 h count is *above* comesBackAbove, so the
  // first whole number that does it is floor(comesBackAbove) + 1.
  const needed = Math.floor(review.comesBackAbove) + 1
  const when = needed === 1 ? 'on its next new alert' : `if ${needed} or more new alerts arrive within 24 hours`
  return `${review.newSince} new since you hid it. It comes back ${when}, or on any high-severity alert.`
}
