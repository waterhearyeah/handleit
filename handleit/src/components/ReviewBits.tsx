import { Link } from 'react-router'
import type { Review } from '../data/explain'

const TAG_LABELS = {
  watching: 'Watching',
  flagged: 'Flagged',
  back: 'Came back',
  hidden: 'Hidden',
  settled: 'Settled',
} as const

/** The small label on a reviewed row: Watching, Flagged, Came back, Hidden or Settled. */
export function ReviewTagChip({ tag }: { tag: keyof typeof TAG_LABELS | null }) {
  if (!tag) return null
  return <span className={`tag tag-${tag}`}>{TAG_LABELS[tag]}</span>
}

/** Shown after hiding an alert: where it went, with Undo. */
export function HiddenNotice({ review, onUndo, onClose }: { review: Review; onUndo: () => void; onClose: () => void }) {
  return (
    <div className="notice" role="status">
      <span>
        {review.settled ? 'Settled' : 'Hidden'} “<strong>{review.description.replace(/\.$/, '')}</strong>”. You can find it on the{' '}
        <Link to={`/reviewed?device=${encodeURIComponent(review.deviceId)}`}>Reviewed page</Link>.
      </span>
      <span className="notice-actions">
        <button type="button" className="linkish" onClick={onUndo}>Undo</button>
        <button type="button" className="linkish" onClick={onClose} aria-label="Close">Close</button>
      </span>
    </div>
  )
}
