import { useEffect, useRef, useState } from 'react'
import { askAI, type ChatTurn } from '../data/explain'
import { useElapsed } from '../data/format'
import type { MitigationItem } from '../data/mitigation'

const HISTORY = 4 // earlier turns sent with each question (the backend uses at most this many)

/** A question and answer, and what it was about: an alert's patternKey, or '' for a general question. */
type Turn = ChatTurn & { fallback: boolean; about: string; label: string }

/**
 * The chat beside the alerts on the Mitigation page. A question is general (about all high-risk
 * alerts) unless the user chose one alert: by clicking its card, or with the + button here.
 * The AI only explains: the severity and the steps stay fixed. Answers are shown as plain text
 * (React escapes them); nothing in them is run. The conversation lives only in this browser tab.
 */
export function MitigationChat({ items, about, onAbout }: {
  items: MitigationItem[]
  about: string // the chosen alert's patternKey, or '' for a general question
  onAbout: (patternKey: string) => void
}) {
  const [turns, setTurns] = useState<Turn[]>([])
  const [question, setQuestion] = useState('')
  const [asking, setAsking] = useState<Turn | null>(null) // the question waiting for its answer
  const [error, setError] = useState<string | null>(null)
  const [model, setModel] = useState<string | null>(null)
  const [picking, setPicking] = useState(false) // the + menu is open
  const elapsed = useElapsed(asking !== null)
  const logRef = useRef<HTMLOListElement>(null)
  const pickerRef = useRef<HTMLDivElement>(null)
  const chosen = items.find((i) => i.patternKey === about) ?? null // an alert that left the list: general
  const shown = asking ? [...turns, asking] : turns

  // Keep the newest message in view.
  useEffect(() => {
    logRef.current?.scrollTo({ top: logRef.current.scrollHeight })
  }, [shown.length])

  // Close the + menu on a click outside it, or on Escape.
  useEffect(() => {
    if (!picking) return
    const outside = (e: MouseEvent) => {
      if (!pickerRef.current?.contains(e.target as Node)) setPicking(false)
    }
    const escape = (e: KeyboardEvent) => e.key === 'Escape' && setPicking(false)
    document.addEventListener('mousedown', outside)
    document.addEventListener('keydown', escape)
    return () => {
      document.removeEventListener('mousedown', outside)
      document.removeEventListener('keydown', escape)
    }
  }, [picking])

  function pick(patternKey: string) {
    onAbout(patternKey)
    setPicking(false)
  }

  function ask(event: React.FormEvent) {
    event.preventDefault()
    const q = question.trim()
    if (!q || asking !== null) return
    const key = chosen?.patternKey ?? ''
    const label = chosen ? `About: ${chosen.description} · ${chosen.deviceName}` : 'About: all high-risk alerts'
    // Only earlier turns about the same alert (or general) are sent; fixed "AI unavailable" answers are left out.
    const history = turns
      .filter((t) => t.about === key && !t.fallback)
      .slice(-HISTORY)
      .map(({ question, answer }) => ({ question, answer }))
    setAsking({ question: q, answer: '', fallback: false, about: key, label })
    setQuestion('')
    setError(null)
    askAI(q, history, chosen && { deviceId: chosen.deviceId, itemId: chosen.itemId })
      .then((r) => {
        setTurns((prev) => [...prev, { question: q, answer: r.answer, fallback: r.fallback, about: key, label }])
        setModel(r.model)
      })
      .catch((err: Error) => {
        setError(err.message)
        setQuestion(q) // give the question back, to try again
      })
      .finally(() => setAsking(null))
  }

  return (
    <section className="mit-chat" aria-labelledby="ask-ai-title">
      <div className="section-head">
        <h2 id="ask-ai-title">Ask the AI</h2>
        <span className="eyebrow faint">Local AI · explains only</span>
      </div>

      <ol className="chat-log" ref={logRef} aria-live="polite">
        {shown.length === 0 && (
          <li className="muted small chat-empty">
            Ask anything about your high-risk alerts. To ask about one alert, click its card or press +.
          </li>
        )}
        {shown.map((t, i) => (
          <li key={i}>
            {(i === 0 || shown[i - 1].label !== t.label) && <p className="chat-label mono faint small">{t.label}</p>}
            <p className="chat-q">{t.question}</p>
            {t === asking ? (
              <p className="chat-a muted">
                Thinking… this can take up to a minute. <span className="mono small">{elapsed}s</span>
              </p>
            ) : (
              <>
                {t.fallback && <p className="fallback-note">AI unavailable, showing a standard answer.</p>}
                <p className="chat-a">{t.answer}</p>
              </>
            )}
          </li>
        ))}
      </ol>

      <form className="composer" onSubmit={ask}>
        {chosen && (
          <span className="chat-chip">
            <span className="sev sev-high">high</span>
            <span className="chip-text">{chosen.description} · {chosen.deviceName}</span>
            <button type="button" aria-label="Stop asking about this alert" onClick={() => onAbout('')}>×</button>
          </span>
        )}
        <div className="composer-row">
          <div className="picker" ref={pickerRef}>
            <button
              type="button"
              className="plus"
              aria-label="Choose a high-risk alert to ask about"
              aria-haspopup="menu"
              aria-expanded={picking}
              onClick={() => setPicking(!picking)}
            >
              +
            </button>
            {picking && (
              <ul className="picker-menu" role="menu" aria-label="Ask about">
                <li role="none">
                  <button type="button" role="menuitemradio" aria-checked={!chosen} onClick={() => pick('')}>
                    All high-risk alerts <span className="muted small">(general question)</span>
                  </button>
                </li>
                {items.map((i) => (
                  <li key={i.patternKey} role="none">
                    <button type="button" role="menuitemradio" aria-checked={chosen === i}
                      onClick={() => pick(i.patternKey)}>
                      <span className="sev sev-high">high</span> {i.description}
                      <span className="mono faint small"> · {i.deviceName}</span>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>
          <input
            type="text"
            value={question}
            maxLength={500}
            aria-label="Your question"
            placeholder={chosen ? 'Ask about this alert…' : 'Ask about your high-risk alerts…'}
            onChange={(e) => setQuestion(e.target.value)}
          />
          <button type="submit" className="btn" disabled={asking !== null || !question.trim()}>Ask</button>
        </div>
      </form>
      {error && <p className="muted" role="alert">{error}</p>}
      <p className="mono faint small note">
        {model ? `Answers by ${model} on this computer. ` : 'Answered by the local AI on this computer. '}
        AI can be wrong; the severity and the steps are fixed.
        {turns.length > 0 && asking === null && (
          <>
            {' '}
            <button type="button" className="linkish" onClick={() => setTurns([])}>Start over</button>
          </>
        )}
      </p>
    </section>
  )
}
