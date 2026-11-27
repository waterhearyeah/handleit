import { Fragment, useState } from 'react'
import { Link } from 'react-router'
import { bringBack, type Review } from '../data/explain'
import { dateTime } from '../data/format'
import { useNetwork } from '../data/useDevices'
import { ExplainPanel } from './ExplainPanel'
import { HiddenNotice, ReviewTagChip } from './ReviewBits'

/**
 * A device's DNS activity from the network slot: where it connects from, and DNS events
 * such as blocked dangerous sites. Each event can be explained and reviewed like an alert.
 * `onChange` tells the device page a decision was saved, so its counts refresh.
 */
export function NetworkPanel({ networkId, onChange }: { networkId: string; onChange: () => void }) {
  const { data, loading, error, reload } = useNetwork(networkId)
  const [explaining, setExplaining] = useState<number | null>(null) // event id with its panel open
  const [hiddenNow, setHiddenNow] = useState<Review | null>(null) // just hidden: offer Undo

  function reviewed(review: Review) {
    if (review.outcome === 'hidden') setHiddenNow(review)
    reload()
    onChange()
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

      {loading ? (
        <p className="muted empty">Loading DNS activity…</p>
      ) : !data ? (
        <p className="muted empty" role="alert">Could not load DNS activity. {error}</p>
      ) : (
        <>
          <dl className="fields posture-fields">
            <div><dt>Seen as</dt><dd className="mono">{data.addresses.join(', ')}</dd></div>
            <div><dt>Last DNS lookup</dt><dd className="mono">{dateTime(data.lastSeen)}</dd></div>
          </dl>

          <h3 className="posture-sub">Recent DNS events</h3>
          {data.events.length === 0 ? (
            <p className="muted empty">
              {data.lastSeen ? 'No DNS events. Ordinary browsing is not recorded.' : 'No DNS activity seen yet.'}
            </p>
          ) : (
            <table>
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
                      <td className="mono">{e.time}</td>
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
        </>
      )}
      <p className="mono faint small note">
        DNS shows which sites a device looked up, not what it did there. Severity comes from fixed rules, never from the AI.
      </p>
    </section>
  )
}
