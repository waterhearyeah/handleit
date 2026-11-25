import { Fragment, useState } from 'react'
import { Link } from 'react-router'
import { show, type Device } from '../data/devices'
import { bringBack, type Review } from '../data/explain'
import { dateTime as when } from '../data/format'
import { usePosture } from '../data/useDevices'
import { ExplainPanel } from './ExplainPanel'
import { HiddenNotice, ReviewTagChip } from './ReviewBits'

/**
 * Current posture and recent posture events of a Headwind (Android) device.
 * `onChange` tells the device page a decision was saved, so its counts refresh.
 */
export function PosturePanel({ deviceId, counts, onChange }: {
  deviceId: string
  counts: Device['alertCounts']
  onChange: () => void
}) {
  const { data, loading, error, reload } = usePosture(deviceId)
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
        <h2>Device posture</h2>
        <span className="eyebrow faint">
          Last 24 hours · {counts.high} high · {counts.medium} medium · {counts.low} low
          {data && data.hiddenCount > 0 && (
            <> · <Link className="hidden-link" to={`/reviewed?device=${encodeURIComponent(deviceId)}`}>
              {data.hiddenCount} hidden →
            </Link></>
          )}
        </span>
      </div>
      {hiddenNow && <HiddenNotice review={hiddenNow} onUndo={undoHide} onClose={() => setHiddenNow(null)} />}

      {loading ? (
        <p className="muted empty">Loading posture…</p>
      ) : !data ? (
        <p className="muted empty">Could not load posture. {error}</p>
      ) : (
        <>
          <dl className="fields posture-fields">
            <div><dt>Android version</dt><dd className="mono">{show(data.current.androidVersion)}</dd></div>
            <div><dt>Security patch level</dt><dd className="mono">{show(data.current.patchLevel)}</dd></div>
            <div><dt>Apps reported</dt><dd className="mono">{show(data.current.appCount)}</dd></div>
            <div><dt>Last sync</dt><dd className="mono">{when(data.current.lastSync)}</dd></div>
          </dl>

          <h3 className="posture-sub">Recent posture changes</h3>
          {data.events.length === 0 ? (
            <p className="muted empty">No changes since monitoring started.</p>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Severity</th>
                  <th>Rule</th>
                  <th>What changed</th>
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
                    {/* Plain text only: package names come from the device. */}
                    <td>{e.summary} <ReviewTagChip tag={e.review} /></td>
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
                        <ExplainPanel deviceId={deviceId} itemId={String(e.id)} onReviewed={reviewed} />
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
        Posture is polled from Headwind MDM. Severity comes from a fixed rule per change type, never from the AI.
      </p>
    </section>
  )
}
