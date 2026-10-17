import { motion } from 'motion/react'

// Deterministic pseudo-random so render stays pure (no Math.random in render).
function rand(i: number, salt: number) {
  const x = Math.sin(i * 12.9898 + salt * 78.233) * 43758.5453
  return x - Math.floor(x)
}

const DROPS = Array.from({ length: 16 }, (_, i) => {
  const angle = (i / 16) * Math.PI * 2 + rand(i, 1) * 0.5
  const dist = 0.55 + rand(i, 2) * 0.45 // × bubble radius
  return {
    dx: Math.cos(angle) * dist,
    dy: Math.sin(angle) * dist,
    size: 5 + rand(i, 3) * 11,
    delay: rand(i, 4) * 0.06,
  }
})

/** The glass bubble itself, drawn in CSS so it can grow and burst. */
export function BubbleShell({ state }: { state: 'idle' | 'hover' | 'burst' | 'form' }) {
  const animate =
    state === 'burst'
      ? { scale: [1.1, 1.24, 1.3], opacity: [1, 0.9, 0] }
      : { scale: state === 'hover' ? 1.1 : 1, opacity: 1 }
  return (
    <motion.div
      className="bubble"
      initial={state === 'form' ? { scale: 1.3, opacity: 0 } : false}
      animate={animate}
      transition={
        state === 'burst'
          ? { duration: 0.26, times: [0, 0.6, 1], ease: 'easeOut' }
          : { type: 'spring', stiffness: 320, damping: 18 }
      }
    >
      <span className="sat sat-a" />
      <span className="sat sat-b" />
    </motion.div>
  )
}

/** Droplets + splash ring that fly out when the bubble bursts. */
export function BurstDroplets({ radius }: { radius: number }) {
  return (
    <div className="burst" aria-hidden>
      <motion.span
        className="splash"
        initial={{ scale: 1, opacity: 0.55 }}
        animate={{ scale: 1.7, opacity: 0 }}
        transition={{ duration: 0.45, ease: 'easeOut' }}
      />
      {DROPS.map((d, i) => (
        <motion.span
          key={i}
          className="drop"
          style={{ width: d.size, height: d.size, marginLeft: -d.size / 2, marginTop: -d.size / 2 }}
          initial={{ x: d.dx * radius * 0.9, y: d.dy * radius * 0.9, scale: 0.4, opacity: 0 }}
          animate={{
            x: d.dx * radius * 2.1,
            y: d.dy * radius * 2.1 + 18,
            scale: [0.4, 1, 0.7],
            opacity: [0, 1, 0],
          }}
          transition={{ duration: 0.55, delay: 0.12 + d.delay, ease: [0.2, 0.7, 0.3, 1] }}
        />
      ))}
    </div>
  )
}
