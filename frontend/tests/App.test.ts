import { mount, flushPromises, type VueWrapper } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import App from '../src/App.vue'

vi.mock('../src/AlertCenter.vue', () => ({ default: { template: '<section aria-label="Alert center stub"></section>' } }))

function snapshot() {
  return {
    environment: 'development', generated_at: new Date().toISOString(), version: { version: '0.1.0-dev.1', commit: 'a'.repeat(40) },
    summary: { package_state: 'not_configured', iso_state: 'not_configured' },
    packages: [{ id: 'ubuntu-24.04', name: 'Ubuntu', version: '24.04', architecture: 'amd64', health: 'not_configured', last_check: null, description: null, base_url: null }],
    releases: [{ id: 'u-desktop', distribution: 'Ubuntu', version: '24.04', variant: 'Desktop', architecture: 'amd64', state: 'not_configured', last_check: null, published_at: null, checksum_url: null, signature_url: null, download_url: null, queued_at: null, bytes: null, warning: null, provenance: 'unobserved' }],
    stats: { download_bytes: null, cache_hit_ratio: null, storage_total_bytes: null, storage_free_bytes: null }, alerts: [],
  }
}
const response = (data: unknown) => Promise.resolve({ ok: true, status: 200, headers: new Headers({ 'content-type': 'application/json' }), json: async () => data } as Response)
let wrapper: VueWrapper | undefined
beforeEach(() => {
  vi.useFakeTimers()
  vi.setSystemTime('2026-10-02T06:00:00Z')
  Object.defineProperty(document, 'hidden', { configurable: true, value: false })
})
afterEach(() => { wrapper?.unmount(); wrapper = undefined; vi.useRealTimers(); vi.unstubAllGlobals() })

describe('development dashboard API behavior', () => {
  it('renders real unconfigured entries without fabricated health, downloads or statistics', async () => {
    vi.stubGlobal('fetch', vi.fn((path: string) => response(path.endsWith('/version') ? snapshot().version : snapshot())))
    wrapper = mount(App)
    await flushPromises()
    expect(wrapper.text()).toContain('Ubuntu 24.04')
    expect(wrapper.text()).toContain('Not configured')
    expect(wrapper.text()).toContain('Not measured')
    expect(wrapper.text()).toContain('No verified download reported')
    expect(wrapper.find('a.download-link').exists()).toBe(false)
    expect(wrapper.find('[role="alert"]').exists()).toBe(false)
  })
  it('shows a recoverable initial API failure and no healthy-state claim', async () => {
    const fetchMock = vi.fn().mockRejectedValue(new Error('Network unavailable'))
    vi.stubGlobal('fetch', fetchMock)
    wrapper = mount(App)
    await flushPromises()
    expect(wrapper.find('[role="alert"]').text()).toContain('No service health or statistics can be confirmed')
    fetchMock.mockImplementation((path: string) => response(path.endsWith('/version') ? snapshot().version : snapshot()))
    await wrapper.find('button.text-button').trigger('click')
    await flushPromises()
    expect(wrapper.find('[role="alert"]').exists()).toBe(false)
    expect(wrapper.text()).toContain('Ubuntu 24.04')
  })
  it('identifies fixtures and offers only their reported verified publication links', async () => {
    const data = snapshot()
    const published = { ...data.releases[0], state: 'UP_TO_DATE', provenance: 'fixture', published_at: data.generated_at, download_url: '/fixtures/image.iso', checksum_url: '/fixtures/SHA256SUMS', signature_url: '/fixtures/SHA256SUMS.gpg' }
    vi.stubGlobal('fetch', vi.fn((path: string) => response(path.endsWith('/version') ? data.version : { ...data, releases: [published] })))
    wrapper = mount(App)
    await flushPromises()
    expect(wrapper.find('.fixture-badge').text()).toContain('not an official image')
    expect(wrapper.find('.download-link').text()).toContain('Download test fixture')
    expect(wrapper.find('.download-link').attributes('href')).toContain('/fixtures/image.iso')
  })
  it('renders empty API lists without inventing distribution entries', async () => {
    const data = { ...snapshot(), packages: [], releases: [] }
    vi.stubGlobal('fetch', vi.fn((path: string) => response(path.endsWith('/version') ? data.version : data)))
    wrapper = mount(App)
    await flushPromises()
    expect(wrapper.text()).toContain('No package entries have been reported.')
    expect(wrapper.text()).toContain('No ISO entries have been reported.')
    expect(wrapper.text()).not.toContain('Ubuntu 24.04')
  })
  it('retains the last report and clearly marks it stale after a refresh failure', async () => {
    const fetchMock = vi.fn((path: string) => response(path.endsWith('/version') ? snapshot().version : snapshot()))
    vi.stubGlobal('fetch', fetchMock)
    wrapper = mount(App)
    await flushPromises()
    fetchMock.mockRejectedValue(new Error('Connection interrupted'))
    await wrapper.find('button.refresh-button').trigger('click')
    await flushPromises()
    expect(wrapper.text()).toContain('Ubuntu 24.04')
    expect(wrapper.find('[role="alert"]').text()).toContain('previous report is still shown')
    expect(wrapper.find('.live-label').text()).toBe('Report stale')
  })
  it('polls every 30 seconds, pauses hidden tabs, and refreshes when visible again', async () => {
    const fetchMock = vi.fn((path: string) => response(path.endsWith('/version') ? snapshot().version : snapshot()))
    vi.stubGlobal('fetch', fetchMock)
    wrapper = mount(App)
    await flushPromises()
    expect(fetchMock).toHaveBeenCalledTimes(2)
    await vi.advanceTimersByTimeAsync(30_000)
    expect(fetchMock).toHaveBeenCalledTimes(4)
    Object.defineProperty(document, 'hidden', { configurable: true, value: true })
    document.dispatchEvent(new Event('visibilitychange'))
    await vi.advanceTimersByTimeAsync(60_000)
    expect(fetchMock).toHaveBeenCalledTimes(4)
    Object.defineProperty(document, 'hidden', { configurable: true, value: false })
    document.dispatchEvent(new Event('visibilitychange'))
    await flushPromises()
    expect(fetchMock).toHaveBeenCalledTimes(6)
  })
  it('aborts an in-flight request when the component is removed', async () => {
    let signal: AbortSignal | undefined
    vi.stubGlobal('fetch', vi.fn((_path: string, options: RequestInit) => {
      signal = options.signal as AbortSignal
      return new Promise((_resolve, reject) => signal?.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError'))))
    }))
    wrapper = mount(App)
    expect(signal?.aborted).toBe(false)
    wrapper.unmount(); wrapper = undefined
    expect(signal?.aborted).toBe(true)
    await flushPromises()
  })
  it('marks old API snapshots stale even when HTTP requests succeed', async () => {
    const old = { ...snapshot(), generated_at: '2026-10-02T05:00:00Z' }
    vi.stubGlobal('fetch', vi.fn((path: string) => response(path.endsWith('/version') ? old.version : old)))
    wrapper = mount(App)
    await flushPromises()
    expect(wrapper.text()).toContain('This report is stale.')
    expect(wrapper.find('.live-label').text()).toBe('Report stale')
  })
})
