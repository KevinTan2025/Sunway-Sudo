import { afterEach, describe, expect, it, vi } from 'vitest'
import { mount } from '@vue/test-utils'
import ThemeToggle from '../src/ThemeToggle.vue'
import { applyTheme, nextTheme, readTheme, saveTheme, themeOrder } from '../src/theme'

const throwingStorage = {
  getItem: () => {
    throw new Error('Blocked')
  },
  setItem: () => {
    throw new Error('Blocked')
  },
  removeItem: () => {
    throw new Error('Blocked')
  },
} as unknown as Storage

afterEach(() => {
  window.localStorage.clear()
  delete document.documentElement.dataset.theme
})

describe('colour theme preference', () => {
  it('falls back to the system theme when storage is unavailable or invalid', () => {
    expect(readTheme(throwingStorage)).toBe('system')
    expect(readTheme(null)).toBe('system')
    window.localStorage.setItem('sudo-theme', 'purple')
    expect(readTheme()).toBe('system')
    expect(() => saveTheme('dark', throwingStorage)).not.toThrow()
  })

  it('stores explicit choices and clears the attribute for the system theme', () => {
    saveTheme('dark')
    expect(readTheme()).toBe('dark')
    applyTheme('dark')
    expect(document.documentElement.dataset.theme).toBe('dark')
    saveTheme('system')
    applyTheme('system')
    expect(window.localStorage.getItem('sudo-theme')).toBeNull()
    expect(document.documentElement.dataset.theme).toBeUndefined()
    expect(themeOrder.map(nextTheme)).toEqual(['light', 'dark', 'system'])
  })

  it('cycles the page theme from the toggle and remembers it', async () => {
    const wrapper = mount(ThemeToggle)
    expect(wrapper.attributes('aria-label')).toBe('Colour theme: System. Switch to Light.')
    await wrapper.trigger('click')
    expect(document.documentElement.dataset.theme).toBe('light')
    expect(window.localStorage.getItem('sudo-theme')).toBe('light')
    await wrapper.trigger('click')
    expect(document.documentElement.dataset.theme).toBe('dark')
    await wrapper.trigger('click')
    expect(document.documentElement.dataset.theme).toBeUndefined()
    wrapper.unmount()
  })

  it('keeps working for this page view when storage writes fail', async () => {
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('Quota exceeded')
    })
    const wrapper = mount(ThemeToggle)
    await wrapper.trigger('click')
    expect(document.documentElement.dataset.theme).toBe('light')
    wrapper.unmount()
  })
})
