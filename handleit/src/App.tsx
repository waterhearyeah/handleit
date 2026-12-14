import { Route, Routes } from 'react-router'
import { Header } from './components/Header'
import { HighAlertsProvider } from './components/HighAlertsProvider'
import { Customize } from './pages/Customize'
import { DeviceDetail } from './pages/DeviceDetail'
import { Mitigation } from './pages/Mitigation'
import { NetworkMap } from './pages/NetworkMap'
import { Reviewed } from './pages/Reviewed'

export default function App() {
  return (
    <HighAlertsProvider>
      <Header />
      <Routes>
        <Route path="/" element={<NetworkMap />} />
        <Route path="/devices/:id" element={<DeviceDetail />} />
        <Route path="/reviewed" element={<Reviewed />} />
        <Route path="/customize" element={<Customize />} />
        <Route path="/mitigation" element={<Mitigation />} />
      </Routes>
    </HighAlertsProvider>
  )
}
