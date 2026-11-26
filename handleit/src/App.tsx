import { Route, Routes } from 'react-router'
import { Header } from './components/Header'
import { Customize } from './pages/Customize'
import { DeviceDetail } from './pages/DeviceDetail'
import { NetworkMap } from './pages/NetworkMap'
import { Reviewed } from './pages/Reviewed'

export default function App() {
  return (
    <>
      <Header />
      <Routes>
        <Route path="/" element={<NetworkMap />} />
        <Route path="/devices/:id" element={<DeviceDetail />} />
        <Route path="/reviewed" element={<Reviewed />} />
        <Route path="/customize" element={<Customize />} />
      </Routes>
    </>
  )
}
