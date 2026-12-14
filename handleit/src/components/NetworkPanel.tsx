import { Fragment, useState } from 'react'
import { Link } from 'react-router'
import { bringBack, looksFine, type Review } from '../data/explain'
import { dateTime, useElapsed } from '../data/format'
import { useNetwork } from '../data/useDevices'
import { RANGE_TEXT, alertTime, useAlertFilter } from '../data/alertFilter'
import { AlertFilters } from './AlertFilters'
import { ExplainPanel } from './ExplainPanel'
import { HiddenNotice, ReviewTagChip } from './ReviewBits'

/**
 * A device's DNS activity from the network slot: where it connects from, and DNS events
 * such as blocked dangerous sites. Each event can be explained and reviewed like an alert, or
 * hidden straight away with "Looks fine" (low and medium only). Filtered like the alert list.
 * `onChange` tells the device page a decision was saved, so its counts refresh.
 */
export function NetworkPanel({ networkId, onChange }: { networkId: string; onChange: () => void }) {
  const filter = useAlertFilter()
  const { data, loading, error, reload } = useNetwork(networkId, filter.range, filter.chosen)
  const [explaining, setExplaining] = useState<number | null>(null) // event id with its panel open
  const [hiddenNow, setHiddenNow] = useState<Review | null>(null) // just hidden: offer Undo
  const [hiding, setHiding] = useState<number | null>(null) // event id being hidden with "Looks fine"
  const [hideError, setHideError] = useState<string | null>(null)
  const hidingFor = useElapsed(hiding !== null)

  function reviewed(review: Review) {
    if (review.outcome === 'hidden') setHiddenNow(review)
    reload()
    onChange()
  }

  /** "Looks fine": hide a low or medium DNS event without the questions. */
  function quickHide(eventId: number) {
    setHiding(eventId)
    setHideError(null)
    looksFine(networkId, String(eventId))
      .then(reviewed)
      .catch((err: Error) => setHideError(err.message))
      .finally(() => setHiding(null))
  }

  function undoHide() {
    if (!hiddenNow) return
    bringBack(hiddenNow.id)
      .then(() => {
        reload()
        onChange()
      })
      .finally(() => setHiddenNow(null))
  }

  return (
    <section className="alerts">
      <div className="section-head">
        <h2>Network (DNS)</h2>
        <span className="eyebrow faint">
          Sites this device looked up
          {data && data.hiddenCount > 0 && (
            <> · <Link className="hidden-link" to={`/reviewed?device=${encodeURIComponent(networkId)}`}>
              {data.hiddenCount} hidden →
            </Link></>
          )}
        </span>
      </div>
      {hiddenNow && <HiddenNotice review={hiddenNow} onUndo={undoHide} onClose={() => setHiddenNow(null)} />}
      {hideError && <p className="muted" role="alert">Could not hide the event. {hideError}</p>}

      {loading && !data ? (
        <p className="muted empty">Loading DNS activity…</p>
      ) : !data ? (
        <p className="muted empty" role="alert">Could not load DNS activity. {error}</p>
      ) : (
        <>
          <dl className="fields posture-fields">
            <div><dt>Seen as</dt><dd className="mono">{data.addresses.join(', ')}</dd></div>
            <div><dt>Last DNS lookup</dt><dd className="mono">{dateTime(data.lastSeen)}</dd></div>
          </dl>

          <h3 className="posture-sub">DNS events</h3>
          <AlertFilters filter={filter} counts={data.counts} />
          {!data.lastSeen ? (
            <p className="muted empty">No DNS activity seen yet.</p>
          ) : filter.chosen.length === 0 ? (
            <p className="muted empty">Choose at least one severity.</p>
          ) : data.events.length === 0 ? (
            <p className="muted empty">
              No open {filter.chosen.join(' or ')} DNS events in {RANGE_TEXT[filter.range]}. Ordinary browsing is not recorded.
            </p>
          ) : (
            <table className={loading ? 'loading' : undefined}>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Severity</th>
                  <th>Rule</th>
                  <th>What happened</th>
                  <th aria-label="Explain" />
                </tr>
              </thead>
              <tbody>
                {data.events.map((e) => (
                  <Fragment key={e.id}>
                    <tr className={e.review === 'flagged' ? 'row-flagged' : undefined}>
                      <td className="mono">{alertTime(e.timestamp, e.time)}</td>
                      <td>
                        <span className={`sev sev-${e.severity}`}>{e.severity}</span>{' '}
                        <span className="mono muted small">lvl {e.level}</span>
                      </td>
                      <td className="mono">{e.ruleId}</td>
                      {/* Plain text only: domain names come from the network. */}
                      <td>
                        {e.summary}
                        {e.count > 1 && <span className="mono muted small"> ×{e.count}</span>}{' '}
                        <ReviewTagChip tag={e.review} />
                      </td>
                      <td className="explain-cell">
                        <button type="button" className="btn small" aria-expanded={explaining === e.id}
                          onClick={() => setExplaining(explaining === e.id ? null : e.id)}>
                          {explaining === e.id ? 'Hide' : 'Explain'}
                        </button>
                        {e.severity !== 'high' && (
                          <button type="button" className="btn small" disabled={hiding !== null}
                            title="Hide this event without answering questions. It moves to the Reviewed page."
                            onClick={() => quickHide(e.id)}>
                            {hiding === e.id ? `Hiding… ${hidingFor}s` : 'Looks fine'}
                          </button>
                        )}
                      </td>
                    </tr>
                    {explaining === e.id && (
                      <tr className="explain-row">
                        <td colSpan={5}>
                          <ExplainPanel deviceId={networkId} itemId={String(e.id)} onReviewed={reviewed} />
                        </td>
                      </tr>
                    )}
                  </Fragment>
                ))}
              </tbody>
            </table>
          )}
          {data.total > data.events.length && (
            <p className="muted small filter-note">
              Showing {data.events.length} of {data.total.toLocaleString()} (flagged first, then high to low, then newest).
            </p>
          )}
        </>
      )}
      <p className="mono faint small note">
        DNS shows which sites a device looked up, not what it did there. Severity comes from fixed rules, never from the AI.
        “Looks fine” hides a low or medium event straight away; high events need the full review.
      </p>
    </section>
  )
}
