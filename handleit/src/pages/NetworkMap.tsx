import { motion, useReducedMotion } from 'motion/react'
import { useEffect, useLayoutEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router'
import houseImg from '../assets/devices/house.png'
import { DeviceNode } from '../components/DeviceNode'
import { MitigationArrows } from '../components/MitigationArrows'
import { ThemeSwitch } from '../components/ThemeSwitch'
import { HOME, type Device } from '../data/devices'
import { useHighAlerts } from '../data/mitigation'
import { useDevices } from '../data/useDevices'

const HOUSE_POS = { x: 50, y: 50 }
const BURST_MS = 560
const LAYOUT_KEY = 'handleit.mapLayout' // where dragged positions are remembered in this browser

type Point = { x: number; y: number }

/** Positions the viewer dragged devices to, kept in this browser only. */
function loadLayout(): Record<string, Point> {
  try {
    return JSON.parse(localStorage.getItem(LAYOUT_KEY) ?? '{}') ?? {}
  } catch {
    return {}
  }
}

function saveLayout(layout: Record<string, Point>) {
  try {
    localStorage.setItem(LAYOUT_KEY, JSON.stringify(layout))
  } catch {
    // Storage blocked (e.g. a private window): the layout just isn't remembered.
  }
}

function useSize<T extends HTMLElement>() {
  const ref = useRef<T>(null)
  const [size, setSize] = useState({ w: 0, h: 0 })
  useLayoutEffect(() => {
    const el = ref.current
    if (!el) return
    const ro = new ResizeObserver(([e]) => setSize({ w: e.contentRect.width, h: e.contentRect.height }))
    ro.observe(el)
    return () => ro.disconnect()
  }, [])
  return [ref, size] as const
}

export function NetworkMap() {
  const navigate = useNavigate()
  const reduceMotion = useReducedMotion()
  const { devices, loading, error } = useDevices()
  const [hovered, setHovered] = useState<string | null>(null)
  const [bursting, setBursting] = useState<string | null>(null)
  const [mapRef, { w, h }] = useSize<HTMLDivElement>()
  const { alarms } = useHighAlerts()
  // One rule for every device: a high item on the Mitigation page that raises the alarm (Wazuh, Headwind
  // or DNS) gives the device a red glow and an arrow. A DNS alarm belongs to the device with that networkId.
  const alarmIds = new Set(alarms.map((a) => a.deviceId))
  const highRiskIds = devices.filter((d) => alarmIds.has(d.id) || (d.networkId !== null && alarmIds.has(d.networkId)))
    .map((d) => d.id)
  const [layout, setLayout] = useState<Record<string, Point>>(loadLayout)
  const timer = useRef<number | undefined>(undefined)

  useEffect(() => () => window.clearTimeout(timer.current), [])

  const bubble = Math.round(Math.min(150, Math.max(84, w * 0.15)))
  const houseR = bubble * 0.5
  const online = devices.filter((d) => d.status === 'online').length
  const focus = devices.find((d) => d.id === (bursting ?? hovered))
  const pos = (d: Device): Point => layout[d.id] ?? d.position

  /** Move a device on the map; `done` is true when the drag ends, so it is remembered. */
  function move(id: string, to: Point, done: boolean) {
    setLayout((prev) => {
      const next = { ...prev, [id]: to }
      if (done) saveLayout(next)
      return next
    })
  }

  function resetLayout() {
    setLayout({})
    saveLayout({})
  }

  function select(id: string) {
    if (bursting) return
    setBursting(id)
    timer.current = window.setTimeout(() => navigate(`/devices/${id}`), reduceMotion ? 0 : BURST_MS)
  }

  const hx = (HOUSE_POS.x / 100) * w
  const hy = (HOUSE_POS.y / 100) * h

  return (
    <main className="page">
      <p className="eyebrow">01 / Overview</p>
      <div className="title-row">
        <div>
          <h1>Your home, connected.</h1>
          <p className="lede">A local view of the devices connected to your home network.</p>
        </div>
        <div className="title-meta">
          <ThemeSwitch />
          <span className="mono">
            {String(devices.length).padStart(2, '0')} devices &nbsp;/&nbsp; {String(online).padStart(2, '0')} online
          </span>
          <span className="legend">
            <span><span className="dot online" aria-hidden /> Online</span>
            <span><span className="dot offline" aria-hidden /> Offline</span>
          </span>
        </div>
      </div>
      <p className="eyebrow faint">Local network map</p>

      <div className="map" ref={mapRef} style={{ ['--bubble' as string]: `${bubble}px` }}>
        <svg className="links" width={w} height={h} aria-hidden>
          {w > 0 &&
            devices.map((d) => {
              const p = pos(d)
              const dx = (p.x / 100) * w
              const dy = (p.y / 100) * h
              const len = Math.max(1, Math.hypot(dx - hx, dy - hy)) // never 0, even if dropped on the house
              const ux = (dx - hx) / len
              const uy = (dy - hy) / len
              const x1 = hx + ux * houseR
              const y1 = hy + uy * houseR
              const x2 = dx - ux * (bubble / 2 + 4)
              const y2 = dy - uy * (bubble / 2 + 4)
              const isFocus = focus?.id === d.id
              const dim = focus && !isFocus
              const off = d.status === 'offline'
              return (
                <g key={d.id} className={`link${isFocus ? ' focus' : ''}${dim ? ' dim' : ''}${off ? ' off' : ''}`}>
                  <line x1={x1} y1={y1} x2={x2} y2={y2} />
                  {!off && !reduceMotion && (
                    <circle r={2.2} className="packet">
                      <animate attributeName="cx" values={`${x2};${x1}`} dur={`${2.8 + d.position.y / 60}s`} repeatCount="indefinite" />
                      <animate attributeName="cy" values={`${y2};${y1}`} dur={`${2.8 + d.position.y / 60}s`} repeatCount="indefinite" />
                      <animate attributeName="opacity" values="0;.8;.8;0" dur={`${2.8 + d.position.y / 60}s`} repeatCount="indefinite" />
                    </circle>
                  )}
                </g>
              )
            })}
        </svg>

        <div className="house" style={{ left: `${HOUSE_POS.x}%`, top: `${HOUSE_POS.y}%`, width: bubble * 1.05 }}>
          <motion.img
            src={houseImg}
            alt=""
            draggable={false}
            initial={{ scale: 0.8, opacity: 0 }}
            animate={{ scale: 1, opacity: 1 }}
            transition={{ type: 'spring', stiffness: 200, damping: 16 }}
          />
          <span className="floor" />
          <div className="node-label">
            <span className="name">{HOME.name}</span>
            <span className="mono muted small">{HOME.ip}</span>
          </div>
        </div>

        {w > 0 &&
          devices.map((d, i) => (
            <DeviceNode
              key={d.id}
              device={d}
              position={pos(d)}
              mapSize={{ w, h }}
              onMove={move}
              index={i}
              size={bubble}
              hovered={hovered === d.id}
              bursting={bursting === d.id}
              highRisk={highRiskIds.includes(d.id)}
              onHover={(id) => !bursting && setHovered(id)}
              onSelect={select}
            />
          ))}
      </div>

      <p className="hint" aria-live="polite">
        {loading
          ? 'Loading devices…'
          : error
            ? `Could not load devices. ${error}`
            : bursting && focus
              ? `The bubble bursts, then opens ${focus.name}'s details.`
              : focus
                ? `${focus.name} is highlighted. Its connection remains visible.`
                : 'Hover over a device to see its status. Select it to explore details. Drag a device to move it.'}
      </p>
      {Object.keys(layout).length > 0 && (
        <p className="hint-action">
          <button type="button" className="btn small" onClick={resetLayout}>Reset layout</button>
        </p>
      )}

      <MitigationArrows deviceIds={highRiskIds} />

      <footer className="pagefoot">
        <span>
          <span className="mono foot-key">Explore</span> Your devices. One home. Hover for status, click for details.
        </span>
        <span className="mono faint">Tools: see Customize</span>
      </footer>
    </main>
  )
}
