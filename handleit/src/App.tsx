import { Route, Routes } from 'react-router'
import { Header } from './components/Header'
import { DeviceDetail } from './pages/DeviceDetail'
import { NetworkMap } from './pages/NetworkMap'

export default function App() {
  return (
    <>
      <Header />
      <Routes>
        <Route path="/" element={<NetworkMap />} />
        <Route path="/devices/:id" element={<DeviceDetail />} />
      </Routes>
    </>
  )
}
