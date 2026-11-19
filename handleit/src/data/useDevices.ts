import { useEffect, useState } from 'react'
import type { Device, DevicePosture } from './devices'

interface ApiState<T> {
  data: T | null
  loading: boolean
  /** Message to show when the backend or its source could not be reached. */
  error: string | null
}

/** Loads one backend URL when the component opens (and again if the URL changes). */
function useApi<T>(url: string): ApiState<T> {
  const [state, setState] = useState<ApiState<T> & { url: string }>({
    url, data: null, loading: true, error: null,
  })

  useEffect(() => {
    const controller = new AbortController()
    fetch(url, { signal: controller.signal })
      .then(async (res) => {
        if (!res.ok) {
          // FastAPI puts the reason in `detail`; a stopped backend gives no JSON at all.
          const body = await res.json().catch(() => null)
          throw new Error(body?.detail ?? `The backend answered with HTTP ${res.status}.`)
        }
        return res.json() as Promise<T>
      })
      .then((data) => setState({ url, data, loading: false, error: null }))
      .catch((err: Error) => {
        if (err.name === 'AbortError') return
        setState({ url, data: null, loading: false, error: err.message })
      })
    return () => controller.abort()
  }, [url])

  // A new URL shows as loading until its own answer arrives.
  return state.url === url ? state : { data: null, loading: true, error: null }
}

/** The device list from GET /api/devices. */
export function useDevices(): { devices: Device[]; loading: boolean; error: string | null } {
  const { data, loading, error } = useApi<Device[]>('/api/devices')
  return { devices: data ?? [], loading, error }
}

/** A Headwind phone's posture from GET /api/devices/{id}/posture. */
export function usePosture(deviceId: string): ApiState<DevicePosture> {
  return useApi<DevicePosture>(`/api/devices/${encodeURIComponent(deviceId)}/posture`)
}
