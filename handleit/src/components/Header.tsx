import { Link, useLocation } from 'react-router'
import houseImg from '../assets/devices/house.png'
import { HOME } from '../data/devices'

export function Header() {
  const { pathname } = useLocation()
  return (
    <header className="topbar">
      <Link to="/" className="brand">
        <img src={houseImg} alt="" width={30} height={30} />
        <span>Home network</span>
      </Link>
      <span className="mono muted url">{window.location.host + pathname}</span>
      <span className="net">
        <span className="dot online" aria-hidden /> {HOME.network} / {HOME.subnet}
      </span>
    </header>
  )
}
