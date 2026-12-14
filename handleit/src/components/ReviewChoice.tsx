import { useState } from 'react'
import { saveReview, type Review, type ReviewOutcome } from '../data/explain'
import { comesBackText, dateTime } from '../data/format'
import { ReviewTagChip } from './ReviewBits'

const OUTCOMES: [ReviewOutcome, string][] = [
  ['hidden', 'Looks fine, hide it'],
  ['watching', 'Keep watching'],
  ['flagged', "I'm worried"],
]

/**
 * After Llama's conclusion: the user decides what happens to the alert.
 * "I'm worried" shows a fixed list of steps (from the backend, not the AI).
 * For a vulnerable package (`similar` alerts), hiding covers all of the package's alerts.
 */
export function ReviewChoice({ explanationId, review, deviceId, similar = 0, onChange }: {
  explanationId: number
  review: Review | null
  deviceId: string
  similar?: number // a package's known vulnerabilities; 0 for a single alert or rule
  onChange: (review: Review) => void
}) {
  const [busy, setBusy] = useState<ReviewOutcome | null>(null)
  const [error, setError] = useState<string | null>(null)

  function choose(outcome: ReviewOutcome) {
    setBusy(outcome)
    setError(null)
    saveReview(deviceId, explanationId, outcome)
      .then(onChange)
      .catch((err: Error) => setError(err.message))
      .finally(() => setBusy(null))
  }

  const current = review && review.status !== 'came_back' ? review.outcome : null
  const backText = review ? comesBackText(review) : null

  return (
    <>
      <h3>What do you want to do?</h3>
      {review && (
        <p className="review-now">
          <ReviewTagChip tag={review.status === 'came_back' ? 'back' : review.outcome} /> You decided on{' '}
          {dateTime(review.reviewedAt)}.{backText && ` ${backText}`}
        </p>
      )}
      <div className="outcomes">
        {OUTCOMES.map(([outcome, fixedLabel]) => {
          const label = outcome === 'hidden' && similar > 0 ? 'Looks fine, hide all similar alerts' : fixedLabel
          return (
          <button
            key={outcome}
            type="button"
            className={`btn${outcome === 'flagged' ? ' danger' : ''}${current === outcome ? ' on' : ''}`}
            aria-pressed={current === outcome}
            disabled={busy !== null}
            onClick={() => choose(outcome)}
          >
            {label}
          </button>
          )
        })}
      </div>
      {similar > 0 && (
        <p className="muted small">
          “Hide all similar alerts” hides every alert for this package version ({similar} known
          vulnerabilit{similar === 1 ? 'y' : 'ies'}), now and on later scans. A new high-severity vulnerability brings it back.
        </p>
      )}
      {error && <p className="muted">{error}</p>}

      {review?.worriedSteps && review.status !== 'came_back' && (
        <>
          <h3>Steps to check and stay safe</h3>
          <ol>{review.worriedSteps.steps.map((s, i) => <li key={i}>{s}</li>)}</ol>
          <p className="get-help">{review.worriedSteps.getHelp}</p>
        </>
      )}
    </>
  )
}
