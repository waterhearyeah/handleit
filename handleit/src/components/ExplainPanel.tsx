import { useEffect, useState } from 'react'
import { fetchExplanation, sendAnswers, type Answer, type Explanation, type Review } from '../data/explain'
import { dateTime as shortDate, useElapsed } from '../data/format'
import { ReviewChoice } from './ReviewChoice'

const CHOICES: [Answer, string][] = [['yes', 'Yes'], ['no', 'No'], ['not_sure', 'Not sure']]

/**
 * Llama's plain-language explanation of one alert or posture event, then the user's decision.
 * All AI text is rendered as plain text (React escapes it); nothing in it is ever run.
 * `onReviewed` tells the page a decision was saved, so it can refresh its list.
 */
export function ExplainPanel({ deviceId, itemId, onReviewed }: {
  deviceId: string
  itemId: string
  onReviewed?: (review: Review) => void
}) {
  const [data, setData] = useState<Explanation | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState<'explain' | 'answers' | null>('explain')
  const [answers, setAnswers] = useState<(Answer | null)[]>([])
  const elapsed = useElapsed(busy !== null)

  /** Show a result, with its stored answers or one empty answer per question. */
  function show(result: Explanation) {
    setData(result)
    setAnswers(result.answers ?? result.explanation.questions.map(() => null))
  }

  // First load when the panel opens; cached explanations come back at once.
  useEffect(() => {
    let live = true
    fetchExplanation(deviceId, itemId)
      .then((result) => live && show(result))
      .catch((err: Error) => live && setError(err.message))
      .finally(() => live && setBusy(null))
    return () => {
      live = false
    }
  }, [deviceId, itemId])

  /** Load again, or with refresh=true ask Llama for a new explanation. */
  function load(refresh: boolean) {
    setBusy('explain')
    setError(null)
    fetchExplanation(deviceId, itemId, refresh)
      .then(show)
      .catch((err: Error) => setError(err.message))
      .finally(() => setBusy(null))
  }

  function submitAnswers() {
    if (!data || data.id === null || answers.some((a) => a === null)) return
    setBusy('answers')
    setError(null)
    sendAnswers(data.id, deviceId, answers as Answer[])
      .then(setData)
      .catch((err: Error) => setError(err.message))
      .finally(() => setBusy(null))
  }

  if (busy === 'explain') {
    return (
      <div className="explain" aria-live="polite">
        <p className="muted">
          Explaining… this can take up to a minute. <span className="mono small">{elapsed}s</span>
        </p>
      </div>
    )
  }
  if (!data) {
    return (
      <div className="explain" aria-live="polite">
        <p className="muted" role="alert">Could not get an explanation. {error}</p>
        <button type="button" className="btn" onClick={() => load(false)}>Try again</button>
      </div>
    )
  }

  const { facts, explanation, conclusion } = data
  const answered = data.answers !== null
  const explanationId = data.id // null for a fallback, which cannot be answered or reviewed
  const actions = (
    <>
      <h3>What you can do</h3>
      <ul>{explanation.whatYouCanDo.map((s, i) => <li key={i}>{s}</li>)}</ul>
      {explanation.whatYouCanDoBasis === 'answers' && (
        <p className="muted small">Chosen for your answers from a fixed list of safe actions.</p>
      )}
    </>
  )

  return (
    <div className="explain" aria-live="polite">
      <p className="explain-facts mono small">
        <span className={`sev sev-${data.severity}`}>{data.severity}</span>{' '}
        {facts.source} rule {facts.ruleId}, level {facts.level} · seen {facts.countLast24h}× in 24 h,{' '}
        {facts.countLast7d}× in 7 days, {facts.countTotal}× in total
        {facts.countOtherDevices7d ? ` · ${facts.countOtherDevices7d}× on other devices this week` : ''}
        {' '}· last {shortDate(facts.lastSeen)}
      </p>
      {facts.vulnerabilities && (
        <p className="mono small muted">
          One package, {facts.vulnerabilities.total} known vulnerabilities: {facts.vulnerabilities.high} high,{' '}
          {facts.vulnerabilities.medium} medium, {facts.vulnerabilities.low} low
        </p>
      )}
      {data.fallback && <p className="fallback-note">AI unavailable, showing a standard explanation.</p>}

      <h3>What happened</h3>
      <p>{explanation.whatHappened}</p>

      <h3>Why it matters</h3>
      <p>{explanation.whyItMatters}</p>

      {/* Before the answers the actions sit here; after them, below the conclusion they follow from. */}
      {!conclusion && actions}

      {explanation.possibleReasons.length > 0 && (
        <>
          <h3>Possible reasons</h3>
          <ol>{explanation.possibleReasons.map((r, i) => <li key={i}>{r}</li>)}</ol>
        </>
      )}

      {explanation.questions.length > 0 && <h3>Help narrow it down</h3>}
      <ul className="questions">
        {explanation.questions.map((q, i) => (
          <li key={i}>
            <span>{q}</span>
            <span className="choices" role="radiogroup" aria-label={q}>
              {CHOICES.map(([value, label]) => (
                <button
                  key={value}
                  type="button"
                  role="radio"
                  aria-checked={answers[i] === value}
                  className={`chip${answers[i] === value ? ' on' : ''}`}
                  disabled={answered || busy !== null}
                  onClick={() => setAnswers((prev) => prev.map((a, j) => (j === i ? value : a)))}
                >
                  {label}
                </button>
              ))}
            </span>
          </li>
        ))}
      </ul>
      {!answered && explanation.questions.length > 0 && (
        <button
          type="button"
          className="btn"
          disabled={busy !== null || answers.some((a) => a === null)}
          onClick={submitAnswers}
        >
          {busy === 'answers' ? `Thinking… ${elapsed}s` : 'Get a conclusion'}
        </button>
      )}

      {conclusion && (
        <>
          <h3>Conclusion from your answers</h3>
          {conclusion.mostLikely && <p><strong>Most likely:</strong> {conclusion.mostLikely}</p>}
          {conclusion.ruledOut.length > 0 && (
            <p className="muted small">Ruled out by your answers: {conclusion.ruledOut.join(' · ')}</p>
          )}
          <p>{conclusion.summary}</p>
          {actions}
        </>
      )}

      {conclusion && explanationId !== null && (
        <ReviewChoice
          explanationId={explanationId}
          review={data.review}
          deviceId={deviceId}
          similar={facts.vulnerabilities?.total ?? 0}
          onChange={(review) => {
            setData({ ...data, review })
            onReviewed?.(review)
          }}
        />
      )}

      {error && <p className="muted">{error}</p>}
      {data.fallback ? (
        // A fallback is not stored, so loading again asks Llama again.
        <p className="mono faint small note">
          Standard text from the rule; {data.model} did not answer.{' '}
          <button type="button" className="linkish" disabled={busy !== null} onClick={() => load(false)}>
            Try the AI again
          </button>
        </p>
      ) : (
        <p className="mono faint small note">
          Written by {data.model} on {shortDate(data.createdAt)}. AI can be wrong; the severity comes from the
          fixed rule, never from the AI.{' '}
          <button type="button" className="linkish" disabled={busy !== null} onClick={() => load(true)}>
            Ask again
          </button>
        </p>
      )}
    </div>
  )
}
