import { AnimatePresence, motion } from 'motion/react'
import { useRef, type KeyboardEvent, type PointerEvent } from 'react'
import { deviceImage } from '../data/deviceImage'
import { maxLevel, show, topSeverity, type Device } from '../data/devices'
import { BubbleShell, BurstDroplets } from './Bubble'

type Point = { x: number; y: number }

const DRAG_THRESHOLD_PX = 5 // a smaller movement still counts as a click
const KEY_STEP = 2 // % of the map moved per arrow-key press

/** Keep a moved device inside the map. */
function clamp(p: Point): Point {
  return { x: Math.min(96, Math.max(4, p.x)), y: Math.min(94, Math.max(6, p.y)) }
}

interface Props {
  device: Device
  /** Where the device sits now, in % of the map: its default, or where it was dragged. */
  position: Point
  mapSize: { w: number; h: number }
  onMove: (id: string, to: Point, done: boolean) => void
  size: number
  hovered: boolean
  bursting: boolean
  /** Has a high item that raises the alarm on the Mitigation page: red glow (and an arrow, drawn by the map). */
  highRisk: boolean
  index: number
  onHover: (id: string | null) => void
  onSelect: (id: string) => void
}

export function DeviceNode({ device, position, mapSize, onMove, size, hovered, bursting, highRisk, index, onHover, onSelect }: Props) {
  const side = position.x < 50 ? 'right' : 'left' // card sits toward the house
  const offline = device.status === 'offline'
  const state = bursting ? 'burst' : hovered ? 'hover' : 'idle'
  // A pointer drag in progress: where it started, and whether it moved far enough to be a drag.
  const drag = useRef<{ px: number; py: number; from: Point; moved: boolean } | null>(null)
  const justDragged = useRef(false) // the click that ends a drag must not open the device

  function dragTarget(e: PointerEvent, d: { px: number; py: number; from: Point }): Point {
    return clamp({
      x: d.from.x + ((e.clientX - d.px) / mapSize.w) * 100,
      y: d.from.y + ((e.clientY - d.py) / mapSize.h) * 100,
    })
  }

  function onPointerDown(e: PointerEvent) {
    if (bursting || e.button !== 0) return
    drag.current = { px: e.clientX, py: e.clientY, from: position, moved: false }
    justDragged.current = false
  }

  function onPointerMove(e: PointerEvent) {
    const d = drag.current
    if (!d) return
    if (!d.moved) {
      if (Math.hypot(e.clientX - d.px, e.clientY - d.py) < DRAG_THRESHOLD_PX) return
      d.moved = true
      e.currentTarget.setPointerCapture(e.pointerId) // keep following the pointer outside the bubble
    }
    onMove(device.id, dragTarget(e, d), false)
  }

  function onPointerUp(e: PointerEvent) {
    const d = drag.current
    drag.current = null
    if (d?.moved) {
      justDragged.current = true
      onMove(device.id, dragTarget(e, d), true)
    }
  }

  function onKeyDown(e: KeyboardEvent) {
    const steps: Record<string, Point> = {
      ArrowLeft: { x: -KEY_STEP, y: 0 }, ArrowRight: { x: KEY_STEP, y: 0 },
      ArrowUp: { x: 0, y: -KEY_STEP }, ArrowDown: { x: 0, y: KEY_STEP },
    }
    const step = steps[e.key]
    if (!step || bursting) return
    e.preventDefault()
    onMove(device.id, clamp({ x: position.x + step.x, y: position.y + step.y }), true)
  }

  return (
    <div
      data-device-id={device.id}
      className={`node${offline ? ' offline' : ''}${highRisk ? ' risk-high' : ''}${hovered || bursting ? ' active' : ''}`}
      style={{ left: `${position.x}%`, top: `${position.y}%` }}
    >
      <motion.button
        type="button"
        className="bubble-btn"
        style={{ width: size, height: size }}
        aria-label={`${device.name}, ${device.status}${highRisk ? ', has a high-risk alert' : ''}. Open device details. Arrow keys move it on the map.`}
        onMouseEnter={() => onHover(device.id)}
        onMouseLeave={() => onHover(null)}
        onFocus={() => onHover(device.id)}
        onBlur={() => onHover(null)}
        onClick={() => {
          if (justDragged.current) {
            justDragged.current = false
            return
          }
          onSelect(device.id)
        }}
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={onPointerUp}
        onPointerCancel={() => (drag.current = null)}
        onKeyDown={onKeyDown}
        disabled={bursting}
        initial={{ scale: 0.6, opacity: 0 }}
        animate={{ scale: 1, opacity: 1 }}
        transition={{ type: 'spring', stiffness: 220, damping: 16, delay: 0.1 + index * 0.08 }}
      >
        <div className="float" style={{ animationDelay: `${-index * 1.3}s`, animationDuration: `${5 + index * 0.7}s` }}>
          <BubbleShell state={state} />
          <motion.img
            className={`device-img ${device.kind}`}
            src={deviceImage(device.kind)}
            alt=""
            draggable={false}
            animate={
              bursting
                ? { y: [0, -6, 10, 6], scale: [1.06, 1.1, 0.94, 0.96] }
                : { y: 0, scale: hovered ? 1.06 : 1 }
            }
            transition={bursting ? { duration: 0.5, times: [0, 0.25, 0.7, 1] } : { type: 'spring', stiffness: 320, damping: 18 }}
          />
          {bursting && <BurstDroplets radius={size / 2} />}
        </div>
        <span className="floor" />
      </motion.button>

      <div className="node-label">
        <span className="name">{device.name}</span>
        <span className="mono muted small">{show(device.ip)}</span>
      </div>

      <AnimatePresence>
        {(hovered || bursting) && (
          <StatusCard device={device} side={side} size={size} bursting={bursting} />
        )}
      </AnimatePresence>
    </div>
  )
}

function StatusCard({ device, side, size, bursting }: { device: Device; side: 'left' | 'right'; size: number; bursting: boolean }) {
  const lvl = maxLevel(device)
  const sev = topSeverity(device.alertCounts)
  const { low, medium, high } = device.alertCounts
  const total = low + medium + high
  const noun = device.source === 'Headwind MDM' ? 'posture event' : 'alert'
  const gap = size / 2 + 14
  return (
    <motion.div
      className={`status-card ${side}`}
      style={side === 'right' ? { left: `calc(50% + ${gap}px)` } : { right: `calc(50% + ${gap}px)` }}
      initial={{ opacity: 0, x: side === 'right' ? -8 : 8 }}
      animate={{ opacity: 1, x: 0 }}
      exit={{ opacity: 0, x: side === 'right' ? -6 : 6, transition: { duration: 0.12 } }}
      transition={{ duration: 0.18, ease: 'easeOut' }}
      role="status"
    >
      <div className="sc-head">
        <strong>{device.name}</strong>
        <span className="sc-status">
          <span className={`dot ${device.status}`} aria-hidden />
          {device.status === 'online' ? 'Online' : 'Offline'}
        </span>
      </div>
      <div className="mono muted small">
        {show(device.os)} · {device.source.replace(' agent', '')}
        {device.agentId ? ` ${device.agentId}` : ''}
      </div>
      <div className="sc-alerts">
        <span className={`sev sev-${sev}`}>{sev === 'none' ? 'clear' : sev}</span>
        <span className="mono small">
          {total} {noun}{total === 1 ? '' : 's'} · 24h
          {lvl > 0 && <> · max lvl {lvl}</>}
        </span>
      </div>
      <div className="sc-foot">{bursting ? 'Opening device details… →' : 'Click to view device ↗'}</div>
    </motion.div>
  )
}
