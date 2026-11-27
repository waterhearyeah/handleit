import deviceImg from '../assets/devices/device.svg'
import laptopImg from '../assets/devices/laptop.png'
import phoneImg from '../assets/devices/phone.png'
import type { DeviceKind } from './devices'

/** The picture for a kind of device; a generic device for one seen only by DNS. */
export function deviceImage(kind: DeviceKind): string {
  return kind === 'laptop' ? laptopImg : kind === 'phone' ? phoneImg : deviceImg
}

/** The word for a kind of device, e.g. under its picture. */
export function kindLabel(kind: DeviceKind): string {
  return kind === 'laptop' ? 'Laptop' : kind === 'phone' ? 'Phone' : 'Device'
}
