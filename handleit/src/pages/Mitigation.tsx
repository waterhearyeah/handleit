import { useState } from 'react'
import { Link } from 'react-router'
import { ExplainPanel } from '../components/ExplainPanel'
import { MitigationChat } from '../components/MitigationChat'
import { HiddenNotice, ReviewTagChip } from '../components/ReviewBits'
import { bringBack, looksFine, type Review } from '../data/explain'
import { dateTime, useElapsed } from '../data/format'
import { setStep, useHighAlerts, type MitigationItem, type Stage } from '../data/mitigation'
import { useMitigation } from '../data/useDevices'

/** "1 alert", "3 alerts". */
function plural(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? '' : 's'}`
}

const STAGE_TITLES: Record<Stage, string> = {
  contain: 'Contain: stop it spreading',
  check: 'Check: find out whether it is real',
  recover: 'Recover: fix it and stop it happening again',
}

/**
 * High-risk alerts on the left, newest first, each with a fixed step-by-step plan (MITRE ATT&CK / NIST),
 * the AI explanation and related activity. On the right, a chat with the AI: about all of them, or about
 * one alert, chosen by clicking its card or with the chat's + button.
 */
export function Mitigation() {
  const { data, loading, error, reload } = useMitigation()
  const { reload: reloadAlarm, popups, enablePopups } = useHighAlerts()
  const [chatAbout, setChatAbout] = useState('') // the alert chosen for the chat, or '' for general
  const [hiddenNow, setHiddenNow] = useState<Review | null>(null) // just hidden with "Looks fine": offer Undo

  function changed() {
    reload()
    reloadAlarm()
  }

  function hidden(review: Review) {
    setHiddenNow(review)
    changed()
  }

  function undoHide() {
    if (!hiddenNow) return
    bringBack(hiddenNow.id).then(changed).finally(() => setHiddenNow(null))
  }

  return (
    <main className="page mit-page">
      <div className="detail-top">
        <Link to="/" className="back">← Back to network</Link>
        <span className="eyebrow">06 / Mitigation</span>
      </div>
      <h1>Mitigation</h1>
      <p className="lede">
        High-risk alerts, newest first, each with a step-by-step plan. The steps come from MITRE ATT&amp;CK
        and NIST incident handling, never from the AI.
      </p>
      <p className="popup-setting small">
        {popups === 'default' && (
          <button type="button" className="btn small" onClick={enablePopups}>Turn on pop-up alerts</button>
        )}
        {popups === 'granted' && <span className="muted">Pop-up alerts are on in this browser.</span>}
        {popups === 'denied' && (
          <span className="muted">Pop-up alerts are blocked; allow notifications for this site in the browser.</span>
        )}
      </p>

      <div className="mit-layout">
        <div className="mit-list">
          {hiddenNow && <HiddenNotice review={hiddenNow} onUndo={undoHide} onClose={() => setHiddenNow(null)} />}
          {loading ? (
            <p className="muted empty">Loading high-risk alerts…</p>
          ) : !data ? (
            <p className="muted empty">Could not load high-risk alerts. {error}</p>
          ) : data.items.length === 0 ? (
            <p className="muted empty">No high-risk alerts need you right now.</p>
          ) : (
            data.items.map((item) => (
              <MitigationCard
                key={item.patternKey}
                item={item}
                selected={chatAbout === item.patternKey}
                onSelect={() => setChatAbout(chatAbout === item.patternKey ? '' : item.patternKey)}
                onChange={changed}
                onHidden={hidden}
              />
            ))
          )}
        </div>
        <aside className="mit-side">
          {data && <MitigationChat items={data.items} about={chatAbout} onAbout={setChatAbout} />}
        </aside>
      </div>

      <footer className="pagefoot">
        <span>
          <span className="mono foot-key">Mitigation</span> Review each alert to stop its alarm. “I'm worried” keeps
          the alarm on until every step is ticked; “Keep watching” stays here 30 days; “Looks fine” (or “Settle”, once
          every step is ticked) moves to Reviewed.
        </span>
        <span className="mono faint">Severity from fixed rule levels (Wazuh, Headwind, DNS) · steps from ATT&amp;CK and NIST</span>
      </footer>
    </main>
  )
}

/**
 * One high-risk alert: what it is and on which device, then (unless minimized) the AI explanation,
 * the plan and related activity. Alerts without the alarm start minimized. Minimizing only hides the
 * body, so an open explanation keeps its place. Clicking the card (not a button, link or checkbox)
 * chooses it for the chat, or clicking again goes back to general questions.
 * "Looks fine" hides it without the full review, after one confirm (it is a high-risk alert). Once every
 * step is ticked the same button reads "Settle": same action, and the server stores it as settled.
 */
function MitigationCard({ item, selected, onSelect, onChange, onHidden }: {
  item: MitigationItem
  selected: boolean
  onSelect: () => void
  onChange: () => void
  onHidden: (review: Review) => void
}) {
  const [open, setOpen] = useState(item.alarm)
  const [explaining, setExplaining] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [confirming, setConfirming] = useState(false) // "Looks fine" asks once before hiding
  const [hiding, setHiding] = useState(false)
  const [hideError, setHideError] = useState<string | null>(null)
  const hidingFor = useElapsed(hiding)

  function hide() {
    setHiding(true)
    setHideError(null)
    looksFine(item.deviceId, item.itemId, true)
      .then(onHidden)
      .catch((err: Error) => {
        setHideError(err.message)
        setHiding(false)
        setConfirming(false)
      })
  }

  function toggle(stepId: string, done: boolean) {
    setError(null)
    setStep(item.patternKey, stepId, done).then(onChange).catch((err: Error) => setError(err.message))
  }

  const settles = item.progress.total > 0 && item.progress.done === item.progress.total // plan finished
  const percent = item.progress.total ? Math.round((item.progress.done / item.progress.total) * 100) : 0
  const reviewTag = item.review && item.reviewed ? (item.review.status === 'came_back' ? 'back' : item.review.outcome) : null

  function clickCard(event: React.MouseEvent) {
    const target = event.target as HTMLElement
    // Controls, the explanation and selected text keep their own meaning.
    if (target.closest('a, button, input, label, select, summary, details, .explain, .mit-confirm')) return
    if (window.getSelection()?.toString()) return
    onSelect()
  }

  return (
    <article
      className={`review-card mit-card${item.alarm ? ' alarming' : ''}${selected ? ' selected' : ''}`}
      onClick={clickCard}
      title={selected ? 'Chosen for the chat; click again for general questions' : 'Click to ask the AI about this alert'}
    >
      <div className="review-head">
        <span className="sev sev-high">high</span>
        {item.reviewed ? <ReviewTagChip tag={reviewTag as 'watching' | 'flagged' | 'hidden' | 'back' | null} />
          : <span className="tag tag-flagged">Not reviewed</span>}
        <strong>{item.description}</strong>
        {selected && <span className="mono small mit-in-chat">In the chat</span>}
        <button type="button" className="btn small mit-toggle" aria-expanded={open} onClick={() => setOpen(!open)}>
          {open ? 'Minimize' : 'Expand'}
        </button>
      </div>
      <div className="mit-device">
        <strong>{item.deviceName}</strong>
        <Link className="btn small" to={`/devices/${encodeURIComponent(item.deviceId)}`}>Open device</Link>
        <span className="mono muted small">
          {item.source} rule {item.ruleId}, level {item.level} · {item.count}× in 7 days · last {dateTime(item.lastSeen)}
          {!open && ` · ${item.progress.done} of ${item.progress.total} steps done`}
        </span>
      </div>

      <div hidden={!open}>
        <p className="small mit-still">
          <span className="muted">Still happening?</span>{' '}
          {item.activity.sameAlertLastHour > 0
            ? `Yes: ${item.activity.sameAlertLastHour} of these in the last hour`
            : 'Not in the last hour'}
          {' '}· {plural(item.activity.alertsLastHour, 'alert')} from this device in the last hour
        </p>

        {item.mitre.techniques.length > 0 && (
          <p className="small mit-mitre">
            MITRE ATT&amp;CK: {item.mitre.tactics.join(', ')} ·{' '}
            {item.mitre.techniques.map((t, i) => (
              <span key={t.id}>
                {i > 0 && ', '}
                <a href={t.url} target="_blank" rel="noreferrer">{t.id} {t.name}</a>
              </span>
            ))}
          </p>
        )}

        <div className="review-actions">
          <button type="button" className="btn small" aria-expanded={explaining} onClick={() => setExplaining(!explaining)}>
            {explaining ? 'Hide explanation' : 'Explain with AI'}
          </button>
          <button type="button" className="btn small" aria-expanded={confirming} disabled={hiding}
            onClick={() => setConfirming(!confirming)}>
            {settles ? 'Settle' : 'Looks fine'}
          </button>
        </div>
        {hideError && <p className="muted small" role="alert">Could not {settles ? 'settle' : 'hide'} it. {hideError}</p>}
        {confirming && (
          <div className="mit-confirm small" role="group" aria-label={settles ? 'Confirm settling this alert' : 'Confirm hiding this alert'}>
            <p>
              {settles
                ? 'Every step is done. Mark this alert as settled? It moves to the Reviewed page.'
                : 'Hide this high-risk alert without the full review? It moves to the Reviewed page and its alarm stops.'}{' '}
              {item.patternKey.startsWith('vuln:')
                ? 'This hides every known vulnerability of this package version. A newly found high-severity one brings it back.'
                : 'Its next high-risk alert brings it back.'}
            </p>
            <button type="button" className="btn small" disabled={hiding} onClick={hide}>
              {hiding ? `${settles ? 'Settling' : 'Hiding'}… ${hidingFor}s` : settles ? 'Yes, settle it' : 'Yes, hide it'}
            </button>
            <button type="button" className="linkish" disabled={hiding} onClick={() => setConfirming(false)}>Cancel</button>
          </div>
        )}
        {explaining && <ExplainPanel deviceId={item.deviceId} itemId={item.itemId} onReviewed={onChange} />}

        <h3>Plan</h3>
        {item.reviewed && item.review?.outcome === 'flagged' && item.alarm && (
          <p className="small mit-worried">You chose “I'm worried”: the alarm stays on until every step is ticked.</p>
        )}
        <div className="progress" role="progressbar" aria-valuenow={item.progress.done} aria-valuemin={0}
          aria-valuemax={item.progress.total} aria-label="Steps done">
          <span style={{ width: `${percent}%` }} />
        </div>
        <p className="muted small">{item.progress.done} of {item.progress.total} steps done</p>
        {(['contain', 'check', 'recover'] as Stage[]).map((stage) => {
          const steps = item.steps.filter((s) => s.stage === stage)
          if (!steps.length) return null
          return (
            <div key={stage} className="mit-stage">
              <h4>{STAGE_TITLES[stage]}</h4>
              <ul>
                {steps.map((s) => (
                  <li key={s.id}>
                    <label>
                      <input type="checkbox" checked={s.done} onChange={(e) => toggle(s.id, e.target.checked)} />
                      <span className={s.done ? 'done' : undefined}>{s.text}</span>
                    </label>
                    <span className="mono faint small mit-source">
                      {s.url ? <a href={s.url} target="_blank" rel="noreferrer">{s.source}</a> : s.source}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          )
        })}
        {error && <p className="muted">{error}</p>}

        <details className="mit-timeline">
          <summary>Related activity: {plural(item.timeline.length, 'alert')} on this device in the hour around it</summary>
          <table>
            <tbody>
              {item.timeline.map((t) => (
                <tr key={t.id} className={t.ruleId === item.ruleId ? 'row-flagged' : undefined}>
                  <td className="mono">{t.time}</td>
                  <td><span className={`sev sev-${t.severity}`}>{t.severity}</span></td>
                  <td className="mono">{t.ruleId}</td>
                  <td>{t.description}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </details>
      </div>
    </article>
  )
}
