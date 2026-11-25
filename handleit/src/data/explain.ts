// Llama explanations (POST /api/explanations, /answers) and the user's decisions (/api/reviews).
// Everything in `explanation`, `conclusion` and `worriedSteps` is AI-written text:
// show it as plain text only. See backend/api-contract.md.

import type { Severity } from './devices'

export type Answer = 'yes' | 'no' | 'not_sure'

export interface Explanation {
  id: number
  deviceId: string
  itemId: string
  /** Counted by the backend, not by the AI. */
  facts: {
    source: string
    ruleId: string
    level: number
    severity: Severity // from the rule level; the AI never sets it
    countLast24h: number
    countLast7d: number
    countTotal: number
    countOtherDevices7d: number | null
    firstSeen: string | null
    lastSeen: string | null
  }
  explanation: {
    summary: string
    whyItRepeats: string
    possibleReasons: string[]
    harm: string
    questions: string[]
    nextSteps: string[]
  }
  answers: Answer[] | null
  conclusion: { summary: string; nextSteps: string[] } | null
  model: string
  createdAt: string
  cached: boolean
  /** The user's decision for this pattern, if made. */
  review: Review | null
}

export type ReviewOutcome = 'hidden' | 'watching' | 'flagged'
/** `came_back`: hidden, but new alerts of the rule spiked, so it shows again. */
export type ReviewStatus = ReviewOutcome | 'came_back'

export interface Review {
  id: number
  deviceId: string
  deviceName: string
  source: 'Wazuh' | 'Headwind MDM'
  ruleId: string
  description: string
  level: number
  severity: Severity // from the rule level; the AI never sets it
  outcome: ReviewOutcome
  status: ReviewStatus
  reviewedAt: string
  /** Wazuh only: new alerts of the rule since the review, and of those in the last 24 h. */
  newSince: number | null
  newLast24h: number | null
  /** Wazuh hidden only: the 24 h count above which the rule comes back. */
  comesBackAbove: number | null
  explanationId: number
  itemId: string
  questions: string[]
  answers: Answer[] | null
  conclusion: { summary: string; nextSteps: string[] } | null
  worriedSteps: { steps: string[]; getHelp: string } | null
  /** Only on save: why Llama could not write the steps for a flag (the flag is still saved). */
  stepsError?: string | null
}

async function post<T>(url: string, body: unknown): Promise<T> {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  if (!res.ok) {
    const data = await res.json().catch(() => null)
    throw new Error(data?.detail ?? `The backend answered with HTTP ${res.status}.`)
  }
  return res.json() as Promise<T>
}

/** Get the explanation for an alert or posture event (cached, or written by Llama now). */
export function fetchExplanation(deviceId: string, itemId: string, refresh = false): Promise<Explanation> {
  return post('/api/explanations', { deviceId, itemId, refresh })
}

/** Send the answers to the explanation's questions and get Llama's conclusion. */
export function sendAnswers(explanationId: number, deviceId: string, answers: Answer[]): Promise<Explanation> {
  return post(`/api/explanations/${explanationId}/answers`, { deviceId, answers })
}

/** Save the user's outcome; for "flagged" Llama also writes steps (about a minute). */
export function saveReview(deviceId: string, explanationId: number, outcome: ReviewOutcome): Promise<Review> {
  return post('/api/reviews', { deviceId, explanationId, outcome })
}

/** Ask Llama again for a flagged review's steps. */
export function retrySteps(reviewId: number, deviceId: string): Promise<Review> {
  return post(`/api/reviews/${reviewId}/steps`, { deviceId })
}

/** Bring back: forget the decision so the alert is open again. */
export async function bringBack(reviewId: number): Promise<void> {
  const res = await fetch(`/api/reviews/${reviewId}`, { method: 'DELETE' })
  if (!res.ok) {
    const data = await res.json().catch(() => null)
    throw new Error(data?.detail ?? `The backend answered with HTTP ${res.status}.`)
  }
}
