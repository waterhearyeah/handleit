// Llama explanations (POST /api/explanations, /answers) and the user's decisions (/api/reviews).
// whatHappened, whyItMatters, possibleReasons, questions and the conclusion are AI-written:
// show them as plain text only. whatYouCanDo and worriedSteps are fixed lists from the backend.
// See backend/api-contract.md.

import type { Severity } from './devices'

export type Answer = 'yes' | 'no' | 'not_sure'

export interface Explanation {
  /** null for a fallback (standard) explanation, which is not stored and cannot be answered. */
  id: number | null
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
    alertTime: string
    firstSeen: string | null
    lastSeen: string | null
  }
  /** From the rule level, never from the AI (same as facts.severity). */
  severity: Severity
  explanation: {
    whatHappened: string
    whyItMatters: string
    /** Fixed actions for the rule, shown word for word. */
    whatYouCanDo: string[]
    possibleReasons: string[] // empty for a fallback
    questions: string[] // empty for a fallback
  }
  answers: Answer[] | null
  conclusion: { summary: string } | null
  model: string
  createdAt: string
  /** How long Llama took to write it (or to fail, for a fallback). */
  generationMs: number | null
  cached: boolean
  /** True when Llama was unavailable and a standard explanation is shown instead. */
  fallback: boolean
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
  conclusion: { summary: string } | null
  whatYouCanDo: string[]
  /** Flagged only: the fixed "I'm worried" steps. */
  worriedSteps: { steps: string[]; getHelp: string } | null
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

/** Save the user's outcome after Llama's conclusion. */
export function saveReview(deviceId: string, explanationId: number, outcome: ReviewOutcome): Promise<Review> {
  return post('/api/reviews', { deviceId, explanationId, outcome })
}

/** Bring back: forget the decision so the alert is open again. */
export async function bringBack(reviewId: number): Promise<void> {
  const res = await fetch(`/api/reviews/${reviewId}`, { method: 'DELETE' })
  if (!res.ok) {
    const data = await res.json().catch(() => null)
    throw new Error(data?.detail ?? `The backend answered with HTTP ${res.status}.`)
  }
}
