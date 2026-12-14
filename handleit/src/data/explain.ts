// Llama explanations (POST /api/explanations, /answers), the chat about an alert (POST /api/chat)
// and the user's decisions (/api/reviews).
// whatHappened, whyItMatters, possibleReasons, questions and the conclusion are AI-written:
// show them as plain text only. whatYouCanDo and worriedSteps have fixed wording from the backend
// (after the answers, the AI only chooses which of the safe actions apply).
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
    /** A vulnerable package's distinct CVEs by severity (each from its rule level); else null. */
    vulnerabilities?: { total: number; high: number; medium: number; low: number } | null
  }
  /** From the rule level, never from the AI (same as facts.severity). */
  severity: Severity
  explanation: {
    whatHappened: string
    whyItMatters: string
    /** Safe actions with fixed wording, shown word for word. */
    whatYouCanDo: string[]
    /** 'rule': the rule's default actions. 'answers': the AI chose them from the rule's list after the answers. */
    whatYouCanDoBasis: 'rule' | 'answers'
    possibleReasons: string[] // empty for a fallback
    questions: string[] // empty for a fallback
  }
  answers: Answer[] | null
  /** After the answers. mostLikely and ruledOut repeat Llama's own reasons, picked by number. */
  conclusion: { summary: string; mostLikely: string | null; ruledOut: string[] } | null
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
  /** Hidden after every step of its mitigation plan was ticked ("Settle" on the Mitigation page). */
  settled: boolean
  status: ReviewStatus
  reviewedAt: string
  /** Wazuh only: new alerts of the rule since the review, and of those in the last 24 h. */
  newSince: number | null
  newLast24h: number | null
  /** Wazuh hidden only: the 24 h count above which the rule comes back (null for a package). */
  comesBackAbove: number | null
  /** What newSince counts: alerts, or new CVEs for a vulnerable package (re-reported ones are not new). */
  newUnit: 'alerts' | 'vulnerabilities' | null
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

/** One question and the AI's answer in the Mitigation page chat; the answer is AI-written plain text. */
export interface ChatTurn {
  question: string
  answer: string
}

export interface ChatAnswer {
  answer: string
  model: string
  generationMs: number
  /** True when Llama failed and a fixed answer is shown instead. */
  fallback: boolean
}

/**
 * Ask the local AI a question: about one alert, or (alert null) about all high-risk alerts in general.
 * Nothing is stored: send the earlier turns about the same alert (or general) along.
 */
export function askAI(question: string, history: ChatTurn[], alert: { deviceId: string; itemId: string } | null): Promise<ChatAnswer> {
  return post('/api/chat', { ...alert, question, history })
}

/**
 * "Looks fine" on the device page: hide a low or medium alert without answering the questions.
 * Llama may first write the alert's explanation (for the Reviewed page), so this can take a minute.
 */
export function looksFine(deviceId: string, itemId: string, confirmHigh = false): Promise<Review> {
  return post('/api/reviews/looks-fine', { deviceId, itemId, confirmHigh })
}

/** Bring back: forget the decision so the alert is open again. */
export async function bringBack(reviewId: number): Promise<void> {
  const res = await fetch(`/api/reviews/${reviewId}`, { method: 'DELETE' })
  if (!res.ok) {
    const data = await res.json().catch(() => null)
    throw new Error(data?.detail ?? `The backend answered with HTTP ${res.status}.`)
  }
}
