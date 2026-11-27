import { Fragment, useState } from 'react'
import { Link, useParams } from 'react-router'
import houseImg from '../assets/devices/house.png'
import { BubbleShell } from '../components/Bubble'
import { ExplainPanel } from '../components/ExplainPanel'
import { NetworkPanel } from '../components/NetworkPanel'
import { PosturePanel } from '../components/PosturePanel'
import { HiddenNotice, ReviewTagChip } from '../components/ReviewBits'
import { HOME, severity, show } from '../data/devices'
import { deviceImage, kindLabel } from '../data/deviceImage'
import { bringBack, type Review } from '../data/explain'
import { useDevices } from '../data/useDevices'

export function DeviceDetail() {
  const { id } = useParams()
  const { devices, loading, error, reload } = useDevices()
  const device = devices.find((d) => d.id === id)
  const [explaining, setExplaining] = useState<string | null>(null) // alert id with its panel open
  const [hiddenNow, setHiddenNow] = useState<Review | null>(null) // just hidden: offer Undo

  /** A decision was saved: refresh the list so tags, hiding and counts update. */
  function reviewed(review: Review) {
    if (review.outcome === 'hidden') setHiddenNow(review)
    reload()
  }

  function undoHide() {
    if (!hiddenNow) return
    bringBack(hiddenNow.id).then(reload).finally(() => setHiddenNow(null))
  }

  if (loading || (error && devices.length === 0)) {
    return (
      <main className="page">
        <Link to="/" className="back">← Back to network</Link>
        <h1>{loading ? 'Loading device…' : 'Could not load devices'}</h1>
        {error && <p className="lede">{error}</p>}
      </main>
    )
  }

  if (!device) {
    return (
      <main className="page">
        <Link to="/" className="back">← Back to network</Link>
        <h1>Device not found</h1>
        <p className="lede">No device with the id “{id}” is on this network.</p>
      </main>
    )
  }

  const img = deviceImage(device.kind)
  const fields: [string, string][] = [
    ['IP address', show(device.ip)],
    ['MAC address', show(device.mac)],
    ['Operating system', show(device.os)],
    ['Monitored by', device.source + (device.agentId ? ` · ID ${device.agentId}` : '')],
    ['Network name', HOME.network],
    ['Last seen', `${device.lastSeen} · ${device.status === 'online' ? 'Connected' : 'Disconnected'}`],
  ]

  return (
    <main className="page">
      <div className="detail-top">
        <Link to="/" className="back">← Back to network</Link>
        <span className="eyebrow">04 / Device details</span>
      </div>

      <div className="detail-title">
        <h1>{device.name}</h1>
        <span className="sc-status">
          <span className={`dot ${device.status}`} aria-hidden />
          {device.status === 'online' ? 'Online' : 'Offline'}
        </span>
      </div>
      <p className="lede">Connection, identity and security status on your home network.</p>

      <div className="detail-grid">
        <section className={`device-panel${device.status === 'offline' ? ' offline' : ''}`}>
          <div className="bubble-btn static" style={{ width: 170, height: 170 }}>
            <div className="float">
              <BubbleShell state="form" />
              <img className={`device-img ${device.kind}`} src={img} alt="" />
            </div>
            <span className="floor" />
          </div>
          <div className="node-label">
            <span className="name">{kindLabel(device.kind)}</span>
            <span className="mono muted small">{show(device.ip)}</span>
          </div>
        </section>

        <section>
          <h2>Connection details</h2>
          <dl className="fields">
            {fields.map(([k, v]) => (
              <div key={k}>
                <dt>{k}</dt>
                <dd className="mono">{v}</dd>
              </div>
            ))}
          </dl>
        </section>
      </div>

      {device.source === 'DNS filter only' ? null : device.source === 'Headwind MDM' ? (
        <PosturePanel deviceId={device.id} counts={device.alertCounts} onChange={reload} />
      ) : (
      <section className="alerts">
        <div className="section-head">
          <h2>Recent alerts</h2>
          <span className="eyebrow faint">
            Last 24 hours · {device.alertCounts.high} high · {device.alertCounts.medium} medium · {device.alertCounts.low} low
            {device.hiddenCount > 0 && (
              <> · <Link className="hidden-link" to={`/reviewed?device=${encodeURIComponent(device.id)}`}>
                {device.hiddenCount} hidden →
              </Link></>
            )}
          </span>
        </div>
        {hiddenNow && <HiddenNotice review={hiddenNow} onUndo={undoHide} onClose={() => setHiddenNow(null)} />}
        {device.alerts.length === 0 ? (
          <p className="muted empty">
            {device.hiddenCount > 0 ? 'No open alerts in the last 24 hours.' : 'No alerts in the last 24 hours.'}
          </p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Severity</th>
                <th>Rule</th>
                <th>Description</th>
                <th aria-label="Explain" />
              </tr>
            </thead>
            <tbody>
              {device.alerts.map((a) => {
                const sev = severity(a.level)
                const open = explaining === a.id
                return (
                  <Fragment key={a.id}>
                  <tr className={a.review === 'flagged' ? 'row-flagged' : undefined}>
                    <td className="mono">{a.time}</td>
                    <td>
                      <span className={`sev sev-${sev}`}>{sev}</span> <span className="mono muted small">lvl {a.level}</span>
                    </td>
                    <td className="mono">{a.ruleId}</td>
                    <td>{a.description} <ReviewTagChip tag={a.review} /></td>
                    <td className="explain-cell">
                      <button type="button" className="btn small" aria-expanded={open}
                        onClick={() => setExplaining(open ? null : a.id)}>
                        {open ? 'Hide' : 'Explain'}
                      </button>
                    </td>
                  </tr>
                  {open && (
                    <tr className="explain-row">
                      <td colSpan={5}><ExplainPanel deviceId={device.id} itemId={a.id} onReviewed={reviewed} /></td>
                    </tr>
                  )}
                  </Fragment>
                )
              })}
            </tbody>
          </table>
        )}
        <p className="mono faint small note">
          Severity comes from the Wazuh rule level, never from the AI. Hidden alerts come back on their own if they spike.
        </p>
      </section>
      )}

      {device.networkId && <NetworkPanel networkId={device.networkId} onChange={reload} />}

      <section className="conn">
        <div className="section-head">
          <h2>Connected to home</h2>
          <span className="eyebrow faint">Local connection</span>
        </div>
        <div className="conn-row">
          <div className="conn-end">
            <img src={houseImg} alt="" width={44} />
            <div>
              <div>{HOME.name}</div>
              <div className="mono muted small">{HOME.ip}</div>
            </div>
          </div>
          <div className={`conn-line${device.status === 'offline' ? ' off' : ''}`}>
            <span className="mono muted small">{device.source}</span>
          </div>
          <div className="conn-end">
            <img src={img} alt="" width={44} />
            <div>
              <div>{device.name}</div>
              <div className="mono muted small">{show(device.ip)}</div>
            </div>
          </div>
        </div>
      </section>

      <footer className="pagefoot">
        <span>
          <span className="mono foot-key">Device view</span> The selected device keeps its identity and status. Return to the network to explore another.
        </span>
        <span className="mono faint">
          {device.mock ? 'Mock data' : device.source === 'Headwind MDM' ? 'Live from Headwind MDM' : 'Live from Wazuh'}
        </span>
      </footer>
    </main>
  )
}
