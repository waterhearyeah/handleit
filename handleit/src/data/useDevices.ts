import { useCallback, useEffect, useState } from 'react'
import type { AlertRange, Device, DeviceAlerts, DeviceNetwork, DevicePosture, Severity } from './devices'
import type { Review } from './explain'
import type { MitigationData } from './mitigation'
import type { SlotView } from './sources'

interface ApiState<T> {
  data: T | null
  loading: boolean
  /** Message to show when the backend or its source could not be reached. */
  error: string | null
  /** Fetch again. The current data stays on screen until the new answer arrives. */
  reload: () => void
}

/** Loads one backend URL when the component opens, again if the URL changes, and on reload(). */
function useApi<T>(url: string): ApiState<T> {
  const [version, setVersion] = useState(0)
  const [state, setState] = useState<{ url: string; data: T | null; loading: boolean; error: string | null }>({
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
        // Keep what was already shown for this URL; just report the error.
        setState((prev) => ({ url, data: prev.url === url ? prev.data : null, loading: false, error: err.message }))
      })
    return () => controller.abort()
  }, [url, version])

  const reload = useCallback(() => setVersion((v) => v + 1), [])
  // A new URL shows as loading until its own answer arrives.
  const current = state.url === url ? state : { data: null, loading: true, error: null }
  return { data: current.data, loading: current.loading, error: current.error, reload }
}

/** The device list from GET /api/devices. */
export function useDevices(): { devices: Device[]; loading: boolean; error: string | null; reload: () => void } {
  const { data, loading, error, reload } = useApi<Device[]>('/api/devices')
  return { devices: data ?? [], loading, error, reload }
}

/** A Windows device's open alerts for one time range and the chosen severities. */
export function useDeviceAlerts(deviceId: string, range: AlertRange, severities: Severity[]): ApiState<DeviceAlerts> {
  const query = new URLSearchParams({ range, severity: severities.join(',') })
  return useApi<DeviceAlerts>(`/api/devices/${encodeURIComponent(deviceId)}/alerts?${query}`)
}

/** A Headwind phone's posture from GET /api/devices/{id}/posture. */
export function usePosture(deviceId: string): ApiState<DevicePosture> {
  return useApi<DevicePosture>(`/api/devices/${encodeURIComponent(deviceId)}/posture`)
}

/** A device's DNS activity from GET /api/devices/{networkId}/network. */
export function useNetwork(networkId: string, range: AlertRange, severities: Severity[]): ApiState<DeviceNetwork> {
  const query = new URLSearchParams({ range, severity: severities.join(',') })
  return useApi<DeviceNetwork>(`/api/devices/${encodeURIComponent(networkId)}/network?${query}`)
}

/** Reviewed alerts from GET /api/reviews; empty filters are left out. */
export function useReviews(filters: { device: string; outcome: string; severity: string }): ApiState<Review[]> {
  const params = new URLSearchParams()
  if (filters.device) params.set('device_id', filters.device)
  if (filters.outcome) params.set('outcome', filters.outcome)
  if (filters.severity) params.set('severity', filters.severity)
  const query = params.toString()
  return useApi<Review[]>(`/api/reviews${query ? `?${query}` : ''}`)
}

/** High-risk alerts and their plans from GET /api/mitigation. */
export function useMitigation(): ApiState<MitigationData> {
  return useApi<MitigationData>('/api/mitigation')
}

/** The Customize page's slots from GET /api/sources. */
export function useSources(): ApiState<SlotView[]> {
  return useApi<SlotView[]>('/api/sources')
}
