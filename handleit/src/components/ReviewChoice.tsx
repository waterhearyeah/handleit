import { useState } from 'react'
import { retrySteps, saveReview, type Explanation, type Review, type ReviewOutcome } from '../data/explain'
import { comesBackText, dateTime, useElapsed } from '../data/format'
import { ReviewTagChip } from './ReviewBits'

const OUTCOMES: [ReviewOutcome, string][] = [
  ['hidden', 'Looks fine, hide it'],
  ['watching', 'Keep watching'],
  ['flagged', "I'm worried"],
]

/**
 * After Llama's conclusion: the user decides what happens to the alert.
 * "I'm worried" also asks Llama for concrete steps, which takes about a minute.
 */
export function ReviewChoice({ data, deviceId, onChange }: {
  data: Explanation
  deviceId: string
  onChange: (review: Review) => void
}) {
  const review = data.review
  const [busy, setBusy] = useState<ReviewOutcome | 'steps' | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [stepsError, setStepsError] = useState<string | null>(null)
  const elapsed = useElapsed(busy === 'flagged' || busy === 'steps')

  function choose(outcome: ReviewOutcome) {
    setBusy(outcome)
    setError(null)
    setStepsError(null)
    saveReview(deviceId, data.id, outcome)
      .then((saved) => {
        setStepsError(saved.stepsError ?? null)
        onChange(saved)
      })
      .catch((err: Error) => setError(err.message))
      .finally(() => setBusy(null))
  }

  function askStepsAgain() {
    if (!review) return
    setBusy('steps')
    setStepsError(null)
    retrySteps(review.id, deviceId)
      .then(onChange)
      .catch((err: Error) => setStepsError(err.message))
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
        {OUTCOMES.map(([outcome, label]) => (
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
        ))}
      </div>
      {busy === 'flagged' && <p className="muted">Asking Llama for steps to check… {elapsed}s</p>}
      {error && <p className="muted">{error}</p>}

      {review?.outcome === 'flagged' && review.status !== 'came_back' && (
        review.worriedSteps ? (
          <>
            <h3>Steps to check and stay safe</h3>
            <ol>{review.worriedSteps.steps.map((s, i) => <li key={i}>{s}</li>)}</ol>
            <p className="get-help">{review.worriedSteps.getHelp}</p>
          </>
        ) : busy !== 'flagged' && (
          <p className="muted">
            Llama has not written the steps yet. {stepsError}{' '}
            <button type="button" className="linkish" disabled={busy !== null} onClick={askStepsAgain}>
              {busy === 'steps' ? `Asking… ${elapsed}s` : 'Try again'}
            </button>
          </p>
        )
      )}
    </>
  )
}
