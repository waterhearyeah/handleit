import { useReducedMotion } from 'motion/react'
import { useEffect, useState } from 'react'

/** A curve from the edge of a device bubble to just under the Mitigation link. */
function arrowPath(bubble: DOMRect, link: DOMRect): string {
  const cx = bubble.left + bubble.width / 2
  const cy = bubble.top + bubble.height / 2
  const ex = link.left + link.width / 2
  const ey = link.bottom + 10
  const length = Math.hypot(ex - cx, ey - cy) || 1
  const sx = cx + ((ex - cx) / length) * (bubble.width / 2 + 6)
  const sy = cy + ((ey - cy) / length) * (bubble.height / 2 + 6)
  const bend = (sy - ey) * 0.55
  return `M ${sx} ${sy} C ${sx} ${sy - bend}, ${ex} ${ey + bend}, ${ex} ${ey}`
}

/**
 * Big red arrows from each device with a high alert that raises the alarm to the Mitigation link.
 * They are redrawn every frame, so they follow resizing, scrolling and dragged bubbles.
 */
export function MitigationArrows({ deviceIds }: { deviceIds: string[] }) {
  const reduceMotion = useReducedMotion()
  const [paths, setPaths] = useState<string[]>([])
  const key = deviceIds.join('|')

  useEffect(() => {
    const ids = key.split('|').filter(Boolean)
    let frame = 0
    const draw = () => {
      const link = document.querySelector('[data-mitigation-link]')?.getBoundingClientRect()
      const next = link
        ? ids.flatMap((id) => {
            const bubble = document.querySelector(`[data-device-id="${CSS.escape(id)}"] .bubble-btn`)
            return bubble ? [arrowPath(bubble.getBoundingClientRect(), link)] : []
          })
        : []
      setPaths((prev) => (prev.join() === next.join() ? prev : next))
      frame = requestAnimationFrame(draw)
    }
    frame = requestAnimationFrame(draw)
    return () => cancelAnimationFrame(frame)
  }, [key])

  if (!deviceIds.length || !paths.length) return null
  return (
    <svg className="mitigation-arrows" aria-hidden>
      <defs>
        <marker id="mitigation-arrowhead" viewBox="0 0 10 10" refX="5" refY="5" markerWidth="5" markerHeight="5"
          orient="auto-start-reverse">
          <path d="M 0 0 L 10 5 L 0 10 z" />
        </marker>
      </defs>
      {paths.map((d, i) => (
        <path key={i} d={d} className={reduceMotion ? undefined : 'flow'} markerEnd="url(#mitigation-arrowhead)" />
      ))}
    </svg>
  )
}
