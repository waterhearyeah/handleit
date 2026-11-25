import { useState } from 'react'

type Theme = 'light' | 'dark'
const STORAGE_KEY = 'handleit-theme'

/** The theme index.html applied before the first paint. */
function currentTheme(): Theme {
  return document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light'
}

/** Light/dark switch. The choice is set on <html> and remembered in this browser. */
export function ThemeSwitch() {
  const [theme, setTheme] = useState<Theme>(currentTheme)
  const dark = theme === 'dark'

  function toggle() {
    const next: Theme = dark ? 'light' : 'dark'
    if (next === 'dark') document.documentElement.dataset.theme = 'dark'
    else delete document.documentElement.dataset.theme
    try {
      localStorage.setItem(STORAGE_KEY, next)
    } catch {
      // Storage can be blocked (private window); the switch still works for this visit.
    }
    setTheme(next)
  }

  return (
    <button type="button" role="switch" aria-checked={dark} className="theme-switch" onClick={toggle}>
      <span className="track" aria-hidden>
        <span className="knob" />
      </span>
      Dark mode
    </button>
  )
}
