// Llama explanations: POST /api/explanations and POST /api/explanations/{id}/answers.
// Everything in `explanation` and `conclusion` is AI-written text: show it as plain text only.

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
