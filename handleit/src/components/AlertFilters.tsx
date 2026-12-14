import { ALERT_RANGES, type Severity } from '../data/devices'
import { SEVERITY_ORDER, type AlertFilter } from '../data/alertFilter'

/**
 * Severity toggles (with counts for the whole range) and time-range buttons, then a
 * line saying how many items the severity filter leaves out.
 */
export function AlertFilters({ filter, counts }: { filter: AlertFilter; counts: Record<Severity, number> | undefined }) {
  const leftOut = counts ? SEVERITY_ORDER.filter((s) => !filter.chosen.includes(s) && counts[s] > 0) : []
  return (
    <>
      <div className="alert-filters">
        <div className="seg" role="group" aria-label="Severity">
          {SEVERITY_ORDER.map((sev) => (
            <button key={sev} type="button" className={`btn small${filter.chosen.includes(sev) ? ' on' : ''}`}
              aria-pressed={filter.chosen.includes(sev)} onClick={() => filter.toggle(sev)}>
              <span className={`sev sev-${sev}`}>{sev}</span> {counts ? counts[sev].toLocaleString() : '…'}
            </button>
          ))}
        </div>
        <div className="seg" role="group" aria-label="Time range">
          {ALERT_RANGES.map(([r, label]) => (
            <button key={r} type="button" className={`btn small${filter.range === r ? ' on' : ''}`}
              aria-pressed={filter.range === r} onClick={() => filter.setRange(r)}>
              {label}
            </button>
          ))}
        </div>
      </div>
      {counts && leftOut.length > 0 && (
        <p className="muted small filter-note">
          Not shown: {leftOut.map((s) => `${counts[s].toLocaleString()} ${s}`).join(', ')}. Select a severity above to see them.
        </p>
      )}
    </>
  )
}
