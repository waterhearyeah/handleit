import { useState } from 'react'
import { Link } from 'react-router'
import { useElapsed } from '../data/format'
import { askGuide, chooseSource, LICENCE_LABELS, type GuideAnswer, type SlotView, type ToolView } from '../data/sources'
import { useSources } from '../data/useDevices'

const NONE = 'none'

/**
 * Choose which tool fills each slot (host, mobile, network).
 * Licences, guides and links are fixed text from the backend; only the answers to questions are AI-written.
 */
export function Customize() {
  const { data, loading, error } = useSources()
  // A save answers with the updated page, so it is shown straight away without loading again.
  const [saved, setSaved] = useState<SlotView[] | null>(null)
  const slots = saved ?? data

  return (
    <main className="page">
      <div className="detail-top">
        <Link to="/" className="back">← Back to network</Link>
        <span className="eyebrow">06 / Customize</span>
      </div>
      <h1>Customize your monitor</h1>
      <p className="lede">
        handleit works with different tools for each job. Pick one per slot; the defaults are Wazuh and Headwind MDM.
        Passwords and addresses stay in backend/.env and are never shown here.
      </p>

      {loading ? (
        <p className="muted empty">Loading…</p>
      ) : !slots ? (
        <p className="muted empty" role="alert">Could not load the tools. {error}</p>
      ) : (
        slots.map((slot) => <SlotCard key={slot.slot} slot={slot} onChanged={setSaved} />)
      )}

      <footer className="pagefoot">
        <span>
          <span className="mono foot-key">Customize</span> Tools marked "guide only" need an adapter before handleit can use them.
        </span>
        <span className="mono faint">AI answers can be wrong · follow the official docs</span>
      </footer>
    </main>
  )
}

/** One slot: its current tool and status, a dropdown of options, and the chosen option's details. */
function SlotCard({ slot, onChanged }: { slot: SlotView; onChanged: (slots: SlotView[]) => void }) {
  const [selected, setSelected] = useState(slot.current)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const tool = slot.options.find((t) => t.name === selected) ?? null
  const currentTitle = slot.options.find((t) => t.name === slot.current)?.title ?? 'nothing'

  function use(name: string) {
    setSaving(true)
    setError(null)
    chooseSource(slot.slot, name)
      .then(onChanged)
      .catch((err: Error) => setError(err.message))
      .finally(() => setSaving(false))
  }

  return (
    <section className="slot-card">
      <div className="slot-head">
        <h2>{slot.title}</h2>
        <span className={`status-chip ${slot.status.state}`}>
          {slot.status.state === 'unreachable' ? 'Not reachable' : slot.status.text}
        </span>
      </div>
      {slot.status.state === 'unreachable' && <p className="unreachable-reason">{slot.status.text}</p>}
      <p className="muted small-p">{slot.about}</p>

      <label className="slot-select">
        <span className="eyebrow faint">Tool</span>
        <select value={selected} onChange={(e) => setSelected(e.target.value)}>
          <option value={NONE}>Not used{slot.current === NONE ? ' · in use' : ''}</option>
          {slot.options.map((t) => (
            <option key={t.name} value={t.name}>
              {t.title} — {LICENCE_LABELS[t.licence]}
              {t.supported ? '' : ' (guide only)'}
              {t.name === slot.current ? ' · in use' : ''}
            </option>
          ))}
        </select>
      </label>

      {error && <p className="muted" role="alert">{error}</p>}

      {selected === NONE ? (
        <div className="slot-actions">
          {slot.current === NONE ? (
            <p className="muted small-p">This slot is not used.</p>
          ) : (
            <button type="button" className="btn" disabled={saving} onClick={() => use(NONE)}>
              {saving ? 'Saving…' : `Stop using ${currentTitle}`}
            </button>
          )}
        </div>
      ) : tool ? (
        <ToolDetails slot={slot} tool={tool} saving={saving} currentTitle={currentTitle} onUse={() => use(tool.name)} />
      ) : null}
    </section>
  )
}

/** A tool's licence, support, settings, fixed install guide and the "ask the AI" box. */
function ToolDetails({ slot, tool, saving, currentTitle, onUse }: {
  slot: SlotView
  tool: ToolView
  saving: boolean
  currentTitle: string
  onUse: () => void
}) {
  const inUse = tool.name === slot.current
  return (
    <div className="tool-details">
      <p className="tool-badges">
        <span className={`badge licence-${tool.licence}`}>{LICENCE_LABELS[tool.licence]}</span>
        <span className={`badge ${tool.supported ? 'supported' : 'guide-only'}`}>
          {tool.supported ? 'Supported by handleit' : 'Guide only'}
        </span>
        <span className="muted small">{tool.licenceNote}</span>
      </p>
      <p>{tool.summary}</p>

      {tool.supported ? (
        <>
          {tool.env.length > 0 && (
            <ul className="env-list">
              {tool.env.map((v) => (
                <li key={v.name}>
                  <span className="mono small">{v.name}</span>{' '}
                  <span className={v.set ? 'env-set' : 'env-missing'}>{v.set ? 'set' : 'missing in backend/.env'}</span>
                </li>
              ))}
            </ul>
          )}
          <div className="slot-actions">
            <button type="button" className="btn" disabled={inUse || saving} onClick={onUse}>
              {inUse ? 'In use' : saving ? 'Saving…' : `Use ${tool.title}`}
            </button>
          </div>
        </>
      ) : (
        <p className="guide-only-note">
          Not supported yet: {slot.current === NONE ? 'this slot stays unused' : `handleit keeps using ${currentTitle}`}.
          The guide below shows how to install {tool.title}; an adapter has to be written before handleit can read it.
        </p>
      )}

      <h3>How to install</h3>
      <ol>{tool.guide.map((step, i) => <li key={i}>{step}</li>)}</ol>
      <p className="small">
        Official documentation:{' '}
        <a className="hidden-link" href={tool.docs} target="_blank" rel="noreferrer">{tool.docs}</a>
      </p>

      <AskGuide key={tool.name} slot={slot.slot} tool={tool} />
    </div>
  )
}

/** Ask the local AI about this tool's guide. The answer is plain text and can be wrong. */
function AskGuide({ slot, tool }: { slot: SlotView['slot']; tool: ToolView }) {
  const [question, setQuestion] = useState('')
  const [answer, setAnswer] = useState<GuideAnswer | null>(null)
  const [asking, setAsking] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const elapsed = useElapsed(asking)

  function ask(event: React.FormEvent) {
    event.preventDefault()
    setAsking(true)
    setError(null)
    askGuide(slot, tool.name, question)
      .then(setAnswer)
      .catch((err: Error) => setError(err.message))
      .finally(() => setAsking(false))
  }

  return (
    <form className="ask-guide" onSubmit={ask}>
      <label>
        <span className="eyebrow faint">Ask the AI about this guide</span>
        <input
          type="text"
          value={question}
          maxLength={500}
          placeholder={`e.g. What does step 2 mean for ${tool.title}?`}
          onChange={(e) => setQuestion(e.target.value)}
        />
      </label>
      <button type="submit" className="btn" disabled={asking || !question.trim()}>
        {asking ? `Asking… ${elapsed}s` : 'Ask'}
      </button>
      {asking && <p className="muted small-p">This can take up to a minute.</p>}
      {error && <p className="muted" role="alert">{error}</p>}
      {answer && (
        <div className="guide-answer">
          {answer.fallback && <p className="fallback-note">AI unavailable, showing a standard answer.</p>}
          <p>{answer.answer}</p>
          {!answer.fallback && (
            <p className="mono faint small">
              Answer by {answer.model}. It can be wrong; exact commands are in the official documentation.
            </p>
          )}
        </div>
      )}
    </form>
  )
}
