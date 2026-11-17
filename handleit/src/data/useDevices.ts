import { useEffect, useState } from 'react'
import type { Device } from './devices'

interface DevicesState {
  devices: Device[]
  loading: boolean
  /** Message to show when the backend or Wazuh could not be reached. */
  error: string | null
}

/** Loads the device list from the backend once, when the page opens. */
export function useDevices(): DevicesState {
  const [state, setState] = useState<DevicesState>({ devices: [], loading: true, error: null })

  useEffect(() => {
    const controller = new AbortController()
    fetch('/api/devices', { signal: controller.signal })
      .then(async (res) => {
        if (!res.ok) {
          // FastAPI puts the reason in `detail`; a stopped backend gives no JSON at all.
          const body = await res.json().catch(() => null)
          throw new Error(body?.detail ?? `The backend answered with HTTP ${res.status}.`)
        }
        return res.json() as Promise<Device[]>
      })
      .then((devices) => setState({ devices, loading: false, error: null }))
      .catch((err: Error) => {
        if (err.name === 'AbortError') return
        setState({ devices: [], loading: false, error: err.message })
      })
    return () => controller.abort()
  }, [])

  return state
}
