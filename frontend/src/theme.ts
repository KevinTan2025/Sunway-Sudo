export type ThemePreference = 'system' | 'light' | 'dark'

const storageKey = 'sudo-theme'
export const themeOrder: ThemePreference[] = ['system', 'light', 'dark']

function defaultStorage(): Storage | null {
  try {
    return window.localStorage
  } catch {
    return null
  }
}

// Storage can be missing or throw in private windows; the theme then follows the system.
export function readTheme(storage: Storage | null = defaultStorage()): ThemePreference {
  try {
    const value = storage?.getItem(storageKey)
    return value === 'light' || value === 'dark' ? value : 'system'
  } catch {
    return 'system'
  }
}

export function saveTheme(value: ThemePreference, storage: Storage | null = defaultStorage()) {
  try {
    if (value === 'system') storage?.removeItem(storageKey)
    else storage?.setItem(storageKey, value)
  } catch {
    // The preference still applies to this page view.
  }
}

export function applyTheme(value: ThemePreference, root: HTMLElement = document.documentElement) {
  if (value === 'system') delete root.dataset.theme
  else root.dataset.theme = value
}

export function nextTheme(value: ThemePreference): ThemePreference {
  return themeOrder[(themeOrder.indexOf(value) + 1) % themeOrder.length]
}
