import { useCallback, useEffect, useState, type ReactNode } from 'react'
import { useNavigate } from 'react-router'
import { HighAlertsContext, type HighAlert, type PopupPermission } from '../data/mitigation'

const POLL_MS = 30_000
const NOTIFIED_KEY = 'handleit.notifiedHigh' // alerts already shown as a pop-up in this browser

function popupPermission(): PopupPermission {
  return 'Notification' in window ? Notification.permission : 'unsupported'
}

function loadNotified(): string[] {
  try {
    return JSON.parse(localStorage.getItem(NOTIFIED_KEY) ?? '[]') ?? []
  } catch {
    return []
  }
}

function saveNotified(keys: string[]) {
  try {
    localStorage.setItem(NOTIFIED_KEY, JSON.stringify(keys.slice(-200)))
  } catch {
    // Storage blocked: the same alert may pop up again after a reload.
  }
}

/**
 * Checks for high alerts that raise the alarm every 30 seconds while the dashboard is open,
 * and shows a browser pop-up for each new one; clicking it opens the Mitigation page.
 */
export function HighAlertsProvider({ children }: { children: ReactNode }) {
  const navigate = useNavigate()
  const [alarms, setAlarms] = useState<HighAlert[]>([])
  const [popups, setPopups] = useState<PopupPermission>(popupPermission)
  const [version, setVersion] = useState(0)

  useEffect(() => {
    let live = true
    const check = () =>
      fetch('/api/mitigation/summary')
        .then((res) => (res.ok ? res.json() : null))
        .then((data: { alarms: HighAlert[] } | null) => {
          if (!live || !data) return
          setAlarms(data.alarms)
          if (popupPermission() !== 'granted') return
          const notified = loadNotified()
          for (const alert of data.alarms) {
            const key = `${alert.patternKey}@${alert.lastSeen}` // a newer alert of the same rule pops up again
            if (notified.includes(key)) continue
            const popup = new Notification(`High-risk alert on ${alert.deviceName}`, {
              body: alert.description,
              tag: alert.patternKey,
            })
            popup.onclick = () => {
              window.focus()
              navigate('/mitigation')
              popup.close()
            }
            notified.push(key)
          }
          saveNotified(notified)
        })
        .catch(() => {}) // backend down: keep what was shown; the pages report the error
    check()
    const timer = window.setInterval(check, POLL_MS)
    return () => {
      live = false
      window.clearInterval(timer)
    }
  }, [navigate, version, popups])

  const reload = useCallback(() => setVersion((v) => v + 1), [])
  const enablePopups = useCallback(() => {
    if ('Notification' in window) Notification.requestPermission().then(setPopups)
  }, [])

  return (
    <HighAlertsContext.Provider value={{ alarms, reload, popups, enablePopups }}>
      {children}
    </HighAlertsContext.Provider>
  )
}
