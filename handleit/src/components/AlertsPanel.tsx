import { Fragment, useState } from 'react'
import { Link } from 'react-router'
import { ALERT_RANGES, severity } from '../data/devices'
import { bringBack, looksFine, type Review } from '../data/explain'
import { useElapsed } from '../data/format'
import { useDeviceAlerts } from '../data/useDevices'
import { RANGE_TEXT, alertTime, useAlertFilter } from '../data/alertFilter'
import { AlertFilters } from './AlertFilters'
import { ExplainPanel } from './ExplainPanel'
import { HiddenNotice, ReviewTagChip } from './ReviewBits'

/**
 * A Windows device's open Wazuh alerts, filtered by severity and time range.
 * Low alerts start filtered out: there can be thousands, and they bury the few that matter.
 * The counts on the severity buttons always cover the whole range.
 */
export function AlertsPanel({ deviceId, onChange }: { deviceId: string; onChange: () => void }) {
  const filter = useAlertFilter()
  const { range, chosen } = filter
  const { data, loading, error, reload } = useDeviceAlerts(deviceId, range, chosen)
  const [explaining, setExplaining] = useState<string | null>(null) // alert id with its panel open
  const [hiddenNow, setHiddenNow] = useState<Review | null>(null) // just hidden: offer Undo
  const [hiding, setHiding] = useState<string | null>(null) // alert id being hidden with "Looks fine"
  const [hideError, setHideError] = useState<string | null>(null)
  const hidingFor = useElapsed(hiding !== null)

  /** A decision was saved: refresh this list and the device (map counts). */
  function reviewed(review: Review) {
    if (review.outcome === 'hidden') setHiddenNow(review)
    reload()
    onChange()
  }

  function quickHide(alertId: string) {
    setHiding(alertId)
    setHideError(null)
    looksFine(deviceId, alertId)
      .then(reviewed)
      .catch((err: Error) => setHideError(err.message))
      .finally(() => setHiding(null))
  }

  function undoHide() {
    if (!hiddenNow) return
    bringBack(hiddenNow.id).then(() => { reload(); onChange() }).finally(() => setHiddenNow(null))
  }

  const alerts = data?.alerts ?? []

  return (
    <section className="alerts">
      <div className="section-head">
        <h2>Recent alerts</h2>
        <span className="eyebrow faint">
          Last {ALERT_RANGES.find(([r]) => r === range)?.[1]}
          {data && data.hidden > 0 && (
            <> · <Link className="hidden-link" to={`/reviewed?device=${encodeURIComponent(deviceId)}`}>
              {data.hidden} hidden →
            </Link></>
          )}
        </span>
      </div>

      <AlertFilters filter={filter} counts={data?.counts} />

      {hiddenNow && <HiddenNotice review={hiddenNow} onUndo={undoHide} onClose={() => setHiddenNow(null)} />}
      {hideError && <p className="muted" role="alert">Could not hide the alert. {hideError}</p>}
      {error && <p className="muted" role="alert">{error}</p>}

      {loading && !data ? (
        <p className="muted empty">Loading alerts…</p>
      ) : chosen.length === 0 ? (
        <p className="muted empty">Choose at least one severity.</p>
      ) : alerts.length === 0 ? (
        <p className="muted empty">No open {chosen.join(' or ')} alerts in {RANGE_TEXT[range]}.</p>
      ) : (
        <table className={loading ? 'loading' : undefined}>
          <thead>
            <tr>
              <th>Time</th>
              <th>Severity</th>
              <th>Rule</th>
              <th>Description</th>
              <th aria-label="Explain" />
            </tr>
          </thead>
          <tbody>
            {alerts.map((a) => {
              const sev = severity(a.level)
              const open = explaining === a.id
              return (
                <Fragment key={a.id}>
                <tr className={a.review === 'flagged' ? 'row-flagged' : undefined}>
                  <td className="mono">{alertTime(a.timestamp, a.time)}</td>
                  <td>
                    <span className={`sev sev-${sev}`}>{sev}</span> <span className="mono muted small">lvl {a.level}</span>
                  </td>
                  <td className="mono">{a.ruleId}</td>
                  <td>
                    {a.description} <ReviewTagChip tag={a.review} />
                    {a.group && (
                      <span className="mono muted small group-note">
                        all CVEs of this package version · {a.group.alerts} alert{a.group.alerts === 1 ? '' : 's'} in this range
                      </span>
                    )}
                  </td>
                  <td className="explain-cell">
                    <button type="button" className="btn small" aria-expanded={open}
                      onClick={() => setExplaining(open ? null : a.id)}>
                      {open ? 'Hide' : 'Explain'}
                    </button>
                    {sev !== 'high' && (
                      <button type="button" className="btn small" disabled={hiding !== null}
                        title={a.group
                          ? `Hide all ${a.group.alerts} alerts for ${a.group.package} ${a.group.version} without answering questions. They move to the Reviewed page.`
                          : 'Hide this alert without answering questions. It moves to the Reviewed page.'}
                        onClick={() => quickHide(a.id)}>
                        {hiding === a.id ? `Hiding… ${hidingFor}s` : 'Looks fine'}
                      </button>
                    )}
                  </td>
                </tr>
                {open && (
                  <tr className="explain-row">
                    <td colSpan={5}><ExplainPanel deviceId={deviceId} itemId={a.id} onReviewed={reviewed} /></td>
                  </tr>
                )}
                </Fragment>
              )
            })}
          </tbody>
        </table>
      )}
      {data && data.total > alerts.length && (
        <p className="muted small filter-note">
          Showing {alerts.length} of {data.total.toLocaleString()} (flagged first, then high to low, then newest). Choose fewer severities or a shorter range to narrow it.
        </p>
      )}
      <p className="mono faint small note">
        Severity comes from the Wazuh rule level, never from the AI. Hidden alerts come back on their own if they spike.
        “Looks fine” hides a low or medium alert straight away; high alerts need the full review, or a confirmed “Looks fine” on the Mitigation page.
      </p>
    </section>
  )
}
