import { mount, flushPromises, type VueWrapper } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import App from '../src/App.vue'

vi.mock('../src/AlertCenter.vue', () => ({
  default: { template: '<section aria-label="Alert center stub"></section>' },
}))
vi.mock('../src/TrafficHistory.vue', () => ({
  default: { template: '<section aria-label="Traffic history stub"></section>' },
}))
vi.mock('../src/MetricsDashboard.vue', () => ({
  default: { template: '<section aria-label="Live metrics stub"></section>' },
}))
vi.mock('../src/BenchmarkPanel.vue', () => ({
  default: { template: '<section aria-label="Experiments stub"></section>' },
}))

function snapshot() {
  return {
    environment: 'development',
    generated_at: new Date().toISOString(),
    version: { version: '0.1.0-dev.1', commit: 'a'.repeat(40) },
    summary: { package_state: 'not_configured', iso_state: 'not_configured' },
    packages: [
      {
        id: 'ubuntu-24.04',
        name: 'Ubuntu',
        version: '24.04',
        architecture: 'amd64',
        health: 'not_configured',
        last_check: null,
        description: null,
        base_url: null,
      },
    ],
    releases: [
      {
        id: 'u-desktop',
        distribution: 'Ubuntu',
        version: '24.04',
        variant: 'Desktop',
        architecture: 'amd64',
        state: 'not_configured',
        last_check: null,
        published_at: null,
        checksum_url: null,
        signature_url: null,
        download_url: null,
        queued_at: null,
        bytes: null,
        warning: null,
        provenance: 'unobserved',
      },
    ],
    stats: {
      download_bytes: null,
      cache_hit_ratio: null,
      storage_total_bytes: null,
      storage_free_bytes: null,
    },
    alerts: [],
  }
}
const response = (data: unknown) =>
  Promise.resolve({
    ok: true,
    status: 200,
    headers: new Headers({ 'content-type': 'application/json' }),
    json: async () => data,
  } as Response)
function measurements() {
  return {
    state: 'observed',
    generated_at: '2026-10-02T06:00:00Z',
    window_start: '2026-10-01T06:00:00Z',
    window_seconds: 86400,
    sources: {
      nginx: {
        state: 'observed',
        coverage: 'partial_log_window',
        last_event_at: '2026-10-02T05:59:00Z',
        download_bytes: 1024,
      },
      acng: {
        state: 'observed',
        coverage: 'bounded_log_window',
        last_event_at: '2026-10-02T05:58:00Z',
        cache_hit_ratio: 0.5,
        cache_hit_ratio_basis: 'acng_log_request_efficiency_estimate',
      },
    },
  }
}
let wrapper: VueWrapper | undefined
beforeEach(() => {
  vi.useFakeTimers()
  vi.setSystemTime('2026-10-02T06:00:00Z')
  Object.defineProperty(document, 'hidden', { configurable: true, value: false })
})
afterEach(() => {
  wrapper?.unmount()
  wrapper = undefined
  vi.useRealTimers()
  vi.unstubAllGlobals()
  window.history.replaceState({}, '', '/')
})

describe('development dashboard API behavior', () => {
  it('renders a production snapshot without development-only service labeling', async () => {
    const data = { ...snapshot(), environment: 'production' }
    vi.stubGlobal(
      'fetch',
      vi.fn((path: string) => response(path.endsWith('/version') ? data.version : data)),
    )
    wrapper = mount(App)
    await flushPromises()
    expect(wrapper.find('.environment-badge').text()).toBe('Production')
    expect(wrapper.text()).toContain('Public package downloads and verified ISO images')
    expect(wrapper.text()).not.toContain('You are viewing the development environment')
  })
  it('links to a separate alert center without mounting alerts on the overview', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn((path: string) =>
        response(path.endsWith('/version') ? snapshot().version : snapshot()),
      ),
    )
    wrapper = mount(App)
    await flushPromises()
    expect(wrapper.get('a[href="/alerts/"]').text()).toBe('Alerts')
    expect(wrapper.find('[aria-label="Alert center stub"]').exists()).toBe(false)
  })
  it('does not retain a syncing summary when the real job lease is no longer valid', async () => {
    const data = {
      ...snapshot(),
      summary: { package_state: 'available', iso_state: 'SYNCING' },
      releases: [
        {
          ...snapshot().releases[0],
          state: 'SYNCING',
          sync: {
            mode: 'scheduled',
            state: 'unknown',
            last_sync_at: null,
            started_at: null,
            next_sync_at: null,
            next_check_at: null,
            schedule_state: 'unavailable',
          },
        },
      ],
    }
    vi.stubGlobal(
      'fetch',
      vi.fn((path: string) => response(path.endsWith('/version') ? data.version : data)),
    )
    wrapper = mount(App)
    await flushPromises()
    expect(wrapper.findAll('.service-row')[1].text()).toContain('Unknown')
    expect(wrapper.find('#releases .release-card').text()).not.toContain('Syncing')
  })
  it.each(['/alerts/', '/alerts'])(
    'opens %s without fetching or polling the dashboard',
    async (path) => {
      window.history.replaceState({}, '', path)
      const fetch = vi.fn()
      vi.stubGlobal('fetch', fetch)
      wrapper = mount(App)
      await flushPromises()
      expect(wrapper.find('[aria-label="Alert center stub"]').exists()).toBe(true)
      expect(wrapper.get('a[aria-current="page"]').attributes('href')).toBe('/alerts/')
      expect(wrapper.find('#packages').exists()).toBe(false)
      await vi.advanceTimersByTimeAsync(30_000)
      expect(fetch).not.toHaveBeenCalled()
    },
  )
  it('shows ended security maintenance alongside available retained package delivery', async () => {
    const data = snapshot()
    const retained = {
      ...data.packages[0],
      id: 'debian-11-amd64',
      name: 'Debian',
      version: '11',
      health: 'available',
      metadata_policy: 'retained_archive',
      security_support_ended_on: '2026-08-31',
      support_notice: 'Official security updates have stopped.',
    }
    vi.stubGlobal(
      'fetch',
      vi.fn((path: string) =>
        response(path.endsWith('/version') ? data.version : { ...data, packages: [retained] }),
      ),
    )
    wrapper = mount(App)
    await flushPromises()
    const row = wrapper.get('#packages .package-card')
    expect(row.text()).toContain('Available')
    expect(row.text()).toContain('Retained archive')
    expect(row.text()).toContain('Official security updates ended 2026-08-31.')
  })
  it('opens the root file index without starting dashboard polling', async () => {
    window.history.replaceState({}, '', '/files/')
    const fetch = vi.fn((_path: string, _options?: RequestInit) =>
      response({
        path: '/',
        parent: null,
        kind: 'root',
        observed_at: null,
        entries: [],
        total: 0,
        offset: 0,
        limit: 200,
        has_more: false,
        notice: 'Supported repositories.',
      }),
    )
    vi.stubGlobal('fetch', fetch)
    wrapper = mount(App)
    await flushPromises()
    expect(wrapper.get('h1').text()).toBe('Index of /')
    expect(wrapper.find('a[href="/files/"]').exists()).toBe(true)
    expect(fetch).toHaveBeenCalledTimes(1)
    expect(fetch.mock.calls[0][0]).toBe('/api/v1/browse?path=%2F&offset=0&limit=200')
    await vi.advanceTimersByTimeAsync(30_000)
    expect(fetch).toHaveBeenCalledTimes(1)
  })
  it('shows source-specific measurements with their requested window and incomplete coverage', async () => {
    const data = { ...snapshot(), metrics: measurements() }
    vi.stubGlobal(
      'fetch',
      vi.fn((path: string) => response(path.endsWith('/version') ? data.version : data)),
    )
    wrapper = mount(App)
    await flushPromises()
    const cards = wrapper.findAll('.metric-card')
    expect(cards[0].text()).toContain('1 KiB')
    expect(cards[1].text()).toContain('ACNG request efficiency')
    expect(cards[1].text()).toContain('50%')
    expect(wrapper.find('.measurement-context').text()).toContain('2026-10-01 06:00:00 UTC')
    expect(wrapper.find('.measurement-context').text()).toContain(
      'Partial log window; coverage is incomplete',
    )
    expect(wrapper.find('.measurement-context').text()).toContain('continuity is not verified')
    expect(wrapper.find('.measurement-context').text()).toContain(
      'not a measured hit rate for individual requests',
    )
    expect(wrapper.find('.measurement-context').text()).toContain('include local metadata probes')
  })
  it('does not display a percentage with an unknown measurement basis', async () => {
    const measured = measurements()
    measured.sources.acng.cache_hit_ratio_basis = 'undocumented_counter'
    const data = { ...snapshot(), metrics: measured }
    vi.stubGlobal(
      'fetch',
      vi.fn((path: string) => response(path.endsWith('/version') ? data.version : data)),
    )
    wrapper = mount(App)
    await flushPromises()
    expect(wrapper.findAll('.metric-card')[1].text()).toContain('Not measured')
    expect(wrapper.findAll('.metric-card')[0].text()).toContain('1 KiB')
  })
  it('suppresses stale collector values even inside a fresh API response', async () => {
    const data = { ...snapshot(), metrics: { ...measurements(), state: 'stale' } }
    vi.stubGlobal(
      'fetch',
      vi.fn((path: string) => response(path.endsWith('/version') ? data.version : data)),
    )
    wrapper = mount(App)
    await flushPromises()
    expect(wrapper.findAll('.metric-card')[0].text()).toContain('Not measured')
    expect(wrapper.findAll('.metric-card')[1].text()).toContain('Not measured')
    expect(wrapper.find('.measurement-context').text()).toContain('Collection stale')
  })
  it('keeps legacy unqualified totals hidden and reports absent measurement context', async () => {
    const data = {
      ...snapshot(),
      stats: { ...snapshot().stats, download_bytes: 123456, cache_hit_ratio: 0.8 },
    }
    vi.stubGlobal(
      'fetch',
      vi.fn((path: string) => response(path.endsWith('/version') ? data.version : data)),
    )
    wrapper = mount(App)
    await flushPromises()
    expect(wrapper.findAll('.metric-card')[0].text()).toContain('Not measured')
    expect(wrapper.findAll('.metric-card')[1].text()).toContain('Not measured')
    expect(wrapper.find('.measurement-context').text()).toContain('coverage have not been reported')
  })
  it('distinguishes a recorded zero-byte sample from an empty log window', async () => {
    const measured = measurements()
    measured.sources.nginx.download_bytes = 0
    measured.sources.acng.state = 'no_samples'
    const data = { ...snapshot(), metrics: measured }
    vi.stubGlobal(
      'fetch',
      vi.fn((path: string) => response(path.endsWith('/version') ? data.version : data)),
    )
    wrapper = mount(App)
    await flushPromises()
    expect(wrapper.findAll('.metric-card')[0].text()).toContain('0 B')
    expect(wrapper.findAll('.metric-card')[1].text()).toContain('Not measured')
    expect(wrapper.find('.measurement-context').text()).toContain('traffic is unknown')
  })
  it('renders real unconfigured entries without fabricated health, downloads or statistics', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn((path: string) =>
        response(path.endsWith('/version') ? snapshot().version : snapshot()),
      ),
    )
    wrapper = mount(App)
    await flushPromises()
    expect(wrapper.text()).toContain('Ubuntu 24.04')
    expect(wrapper.text()).toContain('Not configured')
    expect(wrapper.text()).toContain('Not measured')
    expect(wrapper.text()).toContain('No verified download reported')
    expect(wrapper.find('a.download-link').exists()).toBe(false)
    expect(wrapper.find('[role="alert"]').exists()).toBe(false)
    expect(wrapper.get('#releases .release-card .logo-tile img').attributes('src')).toContain(
      'ubuntu-linux',
    )
  })
  it('shows a recoverable initial API failure and no healthy-state claim', async () => {
    const fetchMock = vi.fn().mockRejectedValue(new Error('Network unavailable'))
    vi.stubGlobal('fetch', fetchMock)
    wrapper = mount(App)
    await flushPromises()
    expect(wrapper.find('[role="alert"]').text()).toContain(
      'No service health or statistics can be confirmed',
    )
    fetchMock.mockImplementation((path: string) =>
      response(path.endsWith('/version') ? snapshot().version : snapshot()),
    )
    await wrapper.find('button.text-button').trigger('click')
    await flushPromises()
    expect(wrapper.find('[role="alert"]').exists()).toBe(false)
    expect(wrapper.text()).toContain('Ubuntu 24.04')
  })
  it('identifies fixtures and offers only their reported verified publication links', async () => {
    const data = snapshot()
    const published = {
      ...data.releases[0],
      state: 'UP_TO_DATE',
      provenance: 'fixture',
      published_at: data.generated_at,
      download_url: '/fixtures/image.iso',
      checksum_url: '/fixtures/SHA256SUMS',
      signature_url: '/fixtures/SHA256SUMS.gpg',
    }
    vi.stubGlobal(
      'fetch',
      vi.fn((path: string) =>
        response(path.endsWith('/version') ? data.version : { ...data, releases: [published] }),
      ),
    )
    wrapper = mount(App)
    await flushPromises()
    expect(wrapper.find('.fixture-badge').text()).toContain('not an official image')
    expect(wrapper.find('.download-link').text()).toContain('Download test fixture')
    expect(wrapper.find('.download-link').attributes('href')).toContain('/fixtures/image.iso')
  })
  it('renders empty API lists without inventing distribution entries', async () => {
    const data = { ...snapshot(), packages: [], releases: [] }
    vi.stubGlobal(
      'fetch',
      vi.fn((path: string) => response(path.endsWith('/version') ? data.version : data)),
    )
    wrapper = mount(App)
    await flushPromises()
    expect(wrapper.text()).toContain('No package entries have been reported.')
    expect(wrapper.text()).toContain('No ISO entries have been reported.')
    expect(wrapper.text()).not.toContain('Ubuntu 24.04')
  })
  it('retains the last report and clearly marks it stale after a refresh failure', async () => {
    const fetchMock = vi.fn((path: string) =>
      response(path.endsWith('/version') ? snapshot().version : snapshot()),
    )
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
    const fetchMock = vi.fn((path: string) =>
      response(path.endsWith('/version') ? snapshot().version : snapshot()),
    )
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
    vi.stubGlobal(
      'fetch',
      vi.fn((_path: string, options: RequestInit) => {
        signal = options.signal as AbortSignal
        return new Promise((_resolve, reject) =>
          signal?.addEventListener('abort', () =>
            reject(new DOMException('Aborted', 'AbortError')),
          ),
        )
      }),
    )
    wrapper = mount(App)
    expect(signal?.aborted).toBe(false)
    wrapper.unmount()
    wrapper = undefined
    expect(signal?.aborted).toBe(true)
    await flushPromises()
  })
  it('marks old API snapshots stale even when HTTP requests succeed', async () => {
    const old = { ...snapshot(), generated_at: '2026-10-02T05:00:00Z' }
    vi.stubGlobal(
      'fetch',
      vi.fn((path: string) => response(path.endsWith('/version') ? old.version : old)),
    )
    wrapper = mount(App)
    await flushPromises()
    expect(wrapper.text()).toContain('This report is stale.')
    expect(wrapper.find('.live-label').text()).toBe('Report stale')
  })

  it('summarises reported states honestly in the header', async () => {
    const data = {
      ...snapshot(),
      summary: { package_state: 'available', iso_state: 'UP_TO_DATE' },
    }
    vi.stubGlobal(
      'fetch',
      vi.fn((path: string) => response(path.endsWith('/version') ? data.version : data)),
    )
    wrapper = mount(App)
    await flushPromises()
    expect(wrapper.get('.header-status').text()).toBe('Operational')
    expect(wrapper.get('.overall strong').text()).toBe('All services operational')
    vi.setSystemTime('2026-10-02T06:05:00Z')
    await vi.advanceTimersByTimeAsync(30_000)
    expect(wrapper.get('.header-status').text()).toBe('Status unknown')
    expect(wrapper.get('.overall strong').text()).toBe('Current status unknown')
  })
  it('does not call an unknown image state unconfigured', async () => {
    const data = {
      ...snapshot(),
      summary: { package_state: 'available', iso_state: 'unknown' },
    }
    vi.stubGlobal(
      'fetch',
      vi.fn((path: string) => response(path.endsWith('/version') ? data.version : data)),
    )
    wrapper = mount(App)
    await flushPromises()
    expect(wrapper.get('.header-status').text()).toBe('Partly unknown')
    expect(wrapper.get('.overall strong').text()).toBe('Some service states are unknown')
  })
  it('keeps the setup notice for services that are not configured', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn((path: string) =>
        response(path.endsWith('/version') ? snapshot().version : snapshot()),
      ),
    )
    wrapper = mount(App)
    await flushPromises()
    expect(wrapper.get('.header-status').text()).toBe('Setup pending')
    expect(wrapper.get('.overall strong').text()).toBe('Some services are not configured')
  })
  it('opens the APT guide for a release chosen from its card', async () => {
    const data = {
      ...snapshot(),
      environment: 'production',
      packages: [
        {
          ...snapshot().packages[0],
          id: 'debian-13-amd64',
          name: 'Debian',
          version: '13',
          health: 'available',
          base_url: 'https://sudo.kevin.moe/debian/',
        },
      ],
    }
    vi.stubGlobal(
      'fetch',
      vi.fn((path: string) => response(path.endsWith('/version') ? data.version : data)),
    )
    wrapper = mount(App, { attachTo: document.body })
    await flushPromises()
    await wrapper.get('#packages .package-card button').trigger('click')
    await flushPromises()
    expect((wrapper.get('#apt-release').element as HTMLSelectElement).value).toBe('debian-13-amd64')
    expect(wrapper.get('#apt-sources').element).toBeTruthy()
    expect(document.activeElement?.id).toBe('apt-release')
  })
})
