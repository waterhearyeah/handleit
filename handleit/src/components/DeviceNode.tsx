import { AnimatePresence, motion } from 'motion/react'
import laptopImg from '../assets/devices/laptop.png'
import phoneImg from '../assets/devices/phone.png'
import { maxLevel, show, topSeverity, type Device } from '../data/devices'
import { BubbleShell, BurstDroplets } from './Bubble'

interface Props {
  device: Device
  size: number
  hovered: boolean
  bursting: boolean
  index: number
  onHover: (id: string | null) => void
  onSelect: (id: string) => void
}

export function DeviceNode({ device, size, hovered, bursting, index, onHover, onSelect }: Props) {
  const side = device.position.x < 50 ? 'right' : 'left' // card sits toward the house
  const offline = device.status === 'offline'
  const state = bursting ? 'burst' : hovered ? 'hover' : 'idle'

  return (
    <div
      className={`node${offline ? ' offline' : ''}${hovered || bursting ? ' active' : ''}`}
      style={{ left: `${device.position.x}%`, top: `${device.position.y}%` }}
    >
      <motion.button
        type="button"
        className="bubble-btn"
        style={{ width: size, height: size }}
        aria-label={`${device.name}, ${device.status}. Open device details`}
        onMouseEnter={() => onHover(device.id)}
        onMouseLeave={() => onHover(null)}
        onFocus={() => onHover(device.id)}
        onBlur={() => onHover(null)}
        onClick={() => onSelect(device.id)}
        disabled={bursting}
        initial={{ scale: 0.6, opacity: 0 }}
        animate={{ scale: 1, opacity: 1 }}
        transition={{ type: 'spring', stiffness: 220, damping: 16, delay: 0.1 + index * 0.08 }}
      >
        <div className="float" style={{ animationDelay: `${-index * 1.3}s`, animationDuration: `${5 + index * 0.7}s` }}>
          <BubbleShell state={state} />
          <motion.img
            className={`device-img ${device.kind}`}
            src={device.kind === 'laptop' ? laptopImg : phoneImg}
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
