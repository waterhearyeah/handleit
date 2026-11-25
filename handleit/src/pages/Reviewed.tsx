import { useState } from 'react'
import { Link, useSearchParams } from 'react-router'
import { ReviewTagChip } from '../components/ReviewBits'
import { bringBack, type Review } from '../data/explain'
import { comesBackText, dateTime } from '../data/format'
import { useDevices, useReviews } from '../data/useDevices'

const OUTCOME_FILTERS: [string, string][] = [
  ['', 'All outcomes'],
  ['hidden', 'Hidden'],
  ['came_back', 'Came back'],
  ['watching', 'Watching'],
  ['flagged', 'Flagged'],
]
const SEVERITY_FILTERS: [string, string][] = [['', 'All severities'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low']]
const ANSWER_LABELS = { yes: 'Yes', no: 'No', not_sure: 'Not sure' } as const

/**
 * Alerts the household has reviewed with Llama, and what they decided.
 * Filters live in the URL (?device=&outcome=&severity=), so a device page can link here pre-filtered.
 */
export function Reviewed() {
  const [params, setParams] = useSearchParams()
  const filters = {
    device: params.get('device') ?? '',
    outcome: params.get('outcome') ?? '',
    severity: params.get('severity') ?? '',
  }
  const { data, loading, error, reload } = useReviews(filters)
  const { devices } = useDevices() // names for the device filter
  const [busyId, setBusyId] = useState<number | null>(null)
  const [actionError, setActionError] = useState<string | null>(null)

  function setFilter(key: string, value: string) {
    const next = new URLSearchParams(params)
    if (value) next.set(key, value)
    else next.delete(key)
    setParams(next, { replace: true })
  }

  function bringBackReview(review: Review) {
    setBusyId(review.id)
    setActionError(null)
    bringBack(review.id)
      .then(reload)
      .catch((err: Error) => setActionError(err.message))
      .finally(() => setBusyId(null))
  }

  const deviceOptions = devices.map((d): [string, string] => [d.id, d.name])
  if (filters.device && !deviceOptions.some(([id]) => id === filters.device)) {
    deviceOptions.push([filters.device, filters.device])
  }
  const flagged = data?.filter((r) => r.status === 'flagged') ?? []
  const others = data?.filter((r) => r.status !== 'flagged') ?? []

  return (
    <main className="page">
      <div className="detail-top">
        <Link to="/" className="back">← Back to network</Link>
        <span className="eyebrow">05 / Reviewed</span>
      </div>
      <h1>Reviewed alerts</h1>
      <p className="lede">
        Alerts you looked at with Llama, and what you decided. Hidden alerts come back on their own if they spike.
      </p>

      <div className="filters">
        <label>
          <span className="eyebrow faint">Device</span>
          <select value={filters.device} onChange={(e) => setFilter('device', e.target.value)}>
            <option value="">All devices</option>
            {deviceOptions.map(([id, name]) => <option key={id} value={id}>{name}</option>)}
          </select>
        </label>
        <label>
          <span className="eyebrow faint">Outcome</span>
          <select value={filters.outcome} onChange={(e) => setFilter('outcome', e.target.value)}>
            {OUTCOME_FILTERS.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select>
        </label>
        <label>
          <span className="eyebrow faint">Severity</span>
          <select value={filters.severity} onChange={(e) => setFilter('severity', e.target.value)}>
            {SEVERITY_FILTERS.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select>
        </label>
      </div>

      {actionError && <p className="muted">{actionError}</p>}
      {loading ? (
        <p className="muted empty">Loading reviews…</p>
      ) : !data ? (
        <p className="muted empty">Could not load reviews. {error}</p>
      ) : data.length === 0 ? (
        <p className="muted empty">
          {filters.device || filters.outcome || filters.severity
            ? 'Nothing matches these filters.'
            : 'Nothing reviewed yet. Open a device, click Explain on an alert, answer the questions and choose what to do.'}
        </p>
      ) : (
        <>
          {flagged.length > 0 && (
            <section className="review-group">
              <h2>Flagged by you</h2>
              {flagged.map((r) => (
                <ReviewCard key={r.id} review={r} busy={busyId === r.id} onBringBack={bringBackReview} />
              ))}
            </section>
          )}
          {others.length > 0 && (
            <section className="review-group">
              {flagged.length > 0 && <h2>Everything else</h2>}
              {others.map((r) => (
                <ReviewCard key={r.id} review={r} busy={busyId === r.id} onBringBack={bringBackReview} />
              ))}
            </section>
          )}
        </>
      )}

      <footer className="pagefoot">
        <span>
          <span className="mono foot-key">Reviewed</span> Bring back an alert to see it on its device page again.
        </span>
        <span className="mono faint">AI can be wrong · severity comes from fixed rules</span>
      </footer>
    </main>
  )
}

/** One reviewed alert: what it was, what you decided, and what Llama said. AI text is plain text only. */
function ReviewCard({ review: r, busy, onBringBack }: {
  review: Review
  busy: boolean
  onBringBack: (review: Review) => void
}) {
  const backText = comesBackText(r)
  return (
    <article className="review-card">
      <div className="review-head">
        <span className={`sev sev-${r.severity}`}>{r.severity}</span>
        <ReviewTagChip tag={r.status === 'came_back' ? 'back' : r.status} />
        <strong>{r.description}</strong>
      </div>
      <p className="mono muted small">
        {r.deviceName} · {r.source} rule {r.ruleId}, level {r.level} · decided {dateTime(r.reviewedAt)}
      </p>
      {backText && <p className={`small${r.status === 'came_back' ? ' came-back' : ''}`}>{backText}</p>}

      {r.worriedSteps && (
        <>
          <h3>Steps to check and stay safe</h3>
          <ol>{r.worriedSteps.steps.map((s, i) => <li key={i}>{s}</li>)}</ol>
          <p className="get-help">{r.worriedSteps.getHelp}</p>
        </>
      )}

      <details>
        <summary>Llama's questions and conclusion</summary>
        <ul className="qa">
          {r.questions.map((q, i) => (
            <li key={i}>
              {q} <strong>{r.answers ? ANSWER_LABELS[r.answers[i]] : '—'}</strong>
            </li>
          ))}
        </ul>
        {r.conclusion && (
          <>
            <p>{r.conclusion.summary}</p>
            <ul>{r.conclusion.nextSteps.map((s, i) => <li key={i}>{s}</li>)}</ul>
          </>
        )}
      </details>

      <div className="review-actions">
        <button type="button" className="btn small" disabled={busy} onClick={() => onBringBack(r)}>
          {busy ? 'Bringing back…' : 'Bring back'}
        </button>
        <Link className="btn small" to={`/devices/${encodeURIComponent(r.deviceId)}`}>Open device</Link>
      </div>
    </article>
  )
}
