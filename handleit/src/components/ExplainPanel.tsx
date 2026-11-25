import { useEffect, useState } from 'react'
import { fetchExplanation, sendAnswers, type Answer, type Explanation } from '../data/explain'

const CHOICES: [Answer, string][] = [['yes', 'Yes'], ['no', 'No'], ['not_sure', 'Not sure']]

/** Seconds since `running` became true, so a slow CPU answer does not look frozen. */
function useElapsed(running: boolean): number {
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

function shortDate(iso: string | null): string {
  return iso ? new Date(iso).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : '—'
}

/**
 * Llama's plain-language explanation of one alert or posture event.
 * All AI text is rendered as plain text (React escapes it); nothing in it is ever run.
 */
export function ExplainPanel({ deviceId, itemId }: { deviceId: string; itemId: string }) {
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
    if (!data || answers.some((a) => a === null)) return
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
        <p className="muted">Asking Llama… {elapsed}s. On this laptop it usually takes under a minute.</p>
      </div>
    )
  }
  if (!data) {
    return (
      <div className="explain" aria-live="polite">
        <p className="muted">Could not get an explanation. {error}</p>
        <button type="button" className="btn" onClick={() => load(false)}>Try again</button>
      </div>
    )
  }

  const { facts, explanation, conclusion } = data
  const answered = data.answers !== null

  return (
    <div className="explain" aria-live="polite">
      <p className="explain-facts mono small">
        <span className={`sev sev-${facts.severity}`}>{facts.severity}</span>{' '}
        {facts.source} rule {facts.ruleId}, level {facts.level} · seen {facts.countLast24h}× in 24 h,{' '}
        {facts.countLast7d}× in 7 days, {facts.countTotal}× in total
        {facts.countOtherDevices7d ? ` · ${facts.countOtherDevices7d}× on other devices this week` : ''}
        {' '}· last {shortDate(facts.lastSeen)}
      </p>

      <h3>What this means</h3>
      <p>{explanation.summary}</p>

      <h3>Why it keeps showing</h3>
      <p>{explanation.whyItRepeats}</p>

      <h3>Possible reasons</h3>
      <ol>{explanation.possibleReasons.map((r, i) => <li key={i}>{r}</li>)}</ol>

      <h3>How harmful could it be</h3>
      <p>{explanation.harm}</p>

      <h3>Help narrow it down</h3>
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
      {!answered && (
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
          <p>{conclusion.summary}</p>
        </>
      )}

      <h3>What you can do</h3>
      <ul>{(conclusion?.nextSteps ?? explanation.nextSteps).map((s, i) => <li key={i}>{s}</li>)}</ul>

      {error && <p className="muted">{error}</p>}
      <p className="mono faint small note">
        Written by {data.model} on {shortDate(data.createdAt)}. AI can be wrong; the severity comes from the
        fixed rule, never from the AI.{' '}
        <button type="button" className="linkish" disabled={busy !== null} onClick={() => load(true)}>
          Ask again
        </button>
      </p>
    </div>
  )
}
