// The Customize page: which tool fills each slot (GET/PUT /api/sources) and
// questions about a tool's install guide (POST /api/sources/{slot}/{name}/ask).
// Guides, licences and links are fixed text from the backend; only `answer` is AI-written.

export type Slot = 'host' | 'mobile' | 'network'
export type Licence = 'open-source' | 'free-tier' | 'subscription'

export interface ToolView {
  name: string
  title: string
  licence: Licence
  licenceNote: string
  summary: string
  docs: string
  guide: string[]
  /** True if handleit has an adapter for it, so it can be chosen. */
  supported: boolean
  /** backend/.env settings its adapter needs; only whether each is set, never the value. */
  env: { name: string; set: boolean }[]
}

export interface SlotView {
  slot: Slot
  title: string
  about: string
  /** A tool name, or "none". */
  current: string
  status: { state: 'connected' | 'unreachable' | 'not-used'; text: string }
  options: ToolView[]
}

export interface GuideAnswer {
  answer: string
  model: string
  generationMs: number
  /** True when the AI was unavailable and a fixed answer is shown. */
  fallback: boolean
}

export const LICENCE_LABELS: Record<Licence, string> = {
  'open-source': 'Open source',
  'free-tier': 'Free tier',
  subscription: 'Subscription',
}

async function send<T>(method: string, url: string, body: unknown): Promise<T> {
  const res = await fetch(url, {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  if (!res.ok) {
    const data = await res.json().catch(() => null)
    throw new Error(data?.detail ?? `The backend answered with HTTP ${res.status}.`)
  }
  return res.json() as Promise<T>
}

/** Use another tool (or "none") for a slot; returns the updated page. */
export function chooseSource(slot: Slot, name: string): Promise<SlotView[]> {
  return send('PUT', `/api/sources/${slot}`, { name })
}

/** Ask the local AI a question about one tool's install guide. */
export function askGuide(slot: Slot, name: string, question: string): Promise<GuideAnswer> {
  return send('POST', `/api/sources/${slot}/${encodeURIComponent(name)}/ask`, { question })
}
