import { Link, NavLink, useLocation } from 'react-router'
import houseImg from '../assets/devices/house.png'
import { HOME } from '../data/devices'
import { useHighAlerts } from '../data/mitigation'

export function Header() {
  const { pathname } = useLocation()
  const { alarms } = useHighAlerts()
  const alarm = alarms.length > 0
  return (
    <header className="topbar">
      <nav className="topnav">
        <Link to="/" className="brand">
          <img src={houseImg} alt="" width={30} height={30} />
          <span>Home network</span>
        </Link>
        <NavLink to="/customize" className="nav-link">Customize</NavLink>
        <NavLink to="/reviewed" className="nav-link">Reviewed</NavLink>
        {/* Glows red while a high alert raises the alarm; the map's arrows point here (data-mitigation-link). */}
        <NavLink
          to="/mitigation"
          data-mitigation-link
          className={({ isActive }) => `nav-link${isActive ? ' active' : ''}${alarm ? ' alarm' : ''}`}
          aria-label={alarm ? `Mitigation, ${alarms.length} high-risk alert${alarms.length === 1 ? '' : 's'} need${alarms.length === 1 ? 's' : ''} attention` : undefined}
        >
          Mitigation
        </NavLink>
      </nav>
      <span className="mono muted url">{window.location.host + pathname}</span>
      <span className="net">
        <span className="dot online" aria-hidden /> {HOME.network} / {HOME.subnet}
      </span>
    </header>
  )
}
