import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'

const charts = vi.hoisted(() => [] as { options: any; data: any[]; destroyed: boolean }[])
vi.mock('uplot', () => {
  // jsdom has no canvas; the fake records what the component asks uPlot to draw.
  class FakePlot {
    record: { options: any; data: any[]; destroyed: boolean }
    width: number
    cursor = { idx: null as number | null }
    constructor(options: any, data: any[]) {
      this.width = options.width
      this.record = { options, data, destroyed: false }
      charts.push(this.record)
    }
    setData(data: any[]) {
      this.record.data = data
    }
    setSize() {}
    destroy() {
      this.record.destroyed = true
    }
    static tzDate = (date: Date) => date
  }
  return { default: FakePlot }
})

import MetricsDashboard from '../src/MetricsDashboard.vue'
import {
  formatValue,
  parseLive,
  seriesNames,
  summarize,
  timeTick,
  windowLabel,
} from '../src/timeseries'

const end = 1_790_006_400
function live(overrides: Record<string, unknown> = {}) {
  const timestamps = Array.from({ length: 61 }, (_, index) => end - 3600 + index * 60)
  const series = Object.fromEntries(
    seriesNames.map((name) => [name, timestamps.map((_, index) => (index < 5 ? null : 0.25))]),
  )
  return {
    period: 'live',
    range: '1h',
    state: 'ok',
    generated_at: new Date(end * 1000).toISOString().replace('.000Z', 'Z'),
    start: end - 3600,
    end,
    step: 60,
    timestamps,
    series,
    unavailable: [],
    traffic_collected_at: new Date((end - 30) * 1000).toISOString().replace('.000Z', 'Z'),
    ...overrides,
  }
}
function response(data: unknown, status = 200) {
  return Promise.resolve({
    ok: status === 200,
    status,
    headers: new Headers({ 'content-type': 'application/json' }),
    json: async () => data,
  } as Response)
}
afterEach(() => {
  vi.unstubAllGlobals()
  charts.length = 0
})

describe('live metrics parsing', () => {
  it('keeps aligned points and null gaps', () => {
    const parsed = parseLive(live())
    expect(parsed.timestamps).toHaveLength(61)
    expect(parsed.series.cpu.slice(0, 6)).toEqual([null, null, null, null, null, 0.25])
    expect(parsed.traffic_collected_at).toMatch(/Z$/)
  })

  it.each([
    ['an unknown range', { range: '2h' }],
    ['a step that does not match the range', { step: 300 }],
    ['a misaligned timestamp', { timestamps: [...live().timestamps.slice(0, 60), end + 1] }],
    ['a missing series', { series: { cpu: [] } }],
    [
      'a negative rate',
      { series: { ...live().series, requests_apt: [-1, ...live().series.requests_apt.slice(1)] } },
    ],
    [
      'a ratio above one',
      { series: { ...live().series, cpu: [1.5, ...live().series.cpu.slice(1)] } },
    ],
    ['an unknown unavailable series', { unavailable: ['node_load1'] }],
    ['another period', { period: 'month' }],
  ])('rejects %s', (_, overrides) => {
    expect(() => parseLive(live(overrides))).toThrow('invalid')
  })

  it('formats rates in the units operators read', () => {
    expect(formatValue(0.5, 'bytes')).toBe('0.5 B/s')
    expect(formatValue(3 * 1024 ** 2, 'bytes')).toBe('3 MiB/s')
    expect(formatValue(45_000, 'bits')).toBe('45 kbps')
    expect(formatValue(1.75, 'perMinute')).toBe('1.75/min')
    expect(formatValue(56.04, 'percent')).toBe('56%')
    expect(formatValue(null, 'percent')).toBe('No data')
    expect(summarize([null, 2, 4, null])).toEqual({ latest: 4, min: 2, max: 4, coverage: 0.5 })
    expect(windowLabel(60)).toBe('5-minute')
    expect(windowLabel(7200)).toBe('2-hour')
    expect(timeTick(Date.UTC(2026, 9, 21, 6) / 1000, 3600)).toBe('06:00')
    expect(timeTick(Date.UTC(2026, 9, 21) / 1000, 3600)).toBe('Oct 21')
  })
})

describe('live metrics dashboard', () => {
  it('draws six charts with gaps, scaled units and an accessible summary', async () => {
    const fetch = vi.fn((_url: string, _options?: RequestInit) => response(live()))
    vi.stubGlobal('fetch', fetch)
    const wrapper = mount(MetricsDashboard)
    try {
      await flushPromises()
      expect(fetch.mock.calls[0][0]).toBe('/api/v1/metrics/history?period=live&range=24h')
      expect(wrapper.findAll('.live-card')).toHaveLength(6)
      expect(charts).toHaveLength(6)
      const host = charts[5]
      expect(host.data).toHaveLength(6)
      expect(host.data[1].slice(4, 6)).toEqual([null, 25])
      expect(host.options.series.slice(1).every((line: any) => line.spanGaps === false)).toBe(true)
      expect(host.options.scales.y.range(null, 0, 30)).toEqual([0, 100])
      const network = wrapper.find('[data-chart="network"]')
      expect(network.text()).toContain('2 bps')
      expect(network.text()).toContain('Egress')
      expect(network.find('.sr-only').text()).toContain('92% of points measured')
      expect(wrapper.find('.notice').exists()).toBe(false)
    } finally {
      wrapper.unmount()
    }
    expect(charts.every((chart) => chart.destroyed)).toBe(true)
  })

  it('switches ranges and reports unavailable or stale data honestly', async () => {
    const fetch = vi.fn((_url: string, _options?: RequestInit) => response(live()))
    vi.stubGlobal('fetch', fetch)
    const wrapper = mount(MetricsDashboard)
    try {
      await flushPromises()
      fetch.mockImplementation(() =>
        response(live({ traffic_collected_at: null, unavailable: ['network_tx'] })),
      )
      await wrapper.find('button[aria-label="1 hour"]').trigger('click')
      await flushPromises()
      expect(fetch.mock.calls[1][0]).toContain('range=1h')
      expect(wrapper.find('button[aria-label="1 hour"]').attributes('aria-pressed')).toBe('true')
      expect(wrapper.text()).toContain('Traffic counters are not current')
      expect(wrapper.find('[data-chart="network"]').text()).toContain('unavailable')
      fetch.mockImplementation(() => response(live({ state: 'unavailable' })))
      await wrapper.find('button[aria-label="6 hours"]').trigger('click')
      await flushPromises()
      expect(wrapper.text()).toContain('The metrics store did not answer')
      fetch.mockImplementation(() => response({}, 422))
      await wrapper.find('button[aria-label="7 days"]').trigger('click')
      await flushPromises()
      expect(wrapper.find('[role="alert"]').text()).toContain('could not be loaded')
      expect(wrapper.findAll('.live-card')).toHaveLength(6)
    } finally {
      wrapper.unmount()
    }
  })

  it('pauses refreshes while the page is hidden', async () => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] })
    const fetch = vi.fn((_url: string, _options?: RequestInit) => response(live()))
    vi.stubGlobal('fetch', fetch)
    const hidden = vi.spyOn(document, 'hidden', 'get').mockReturnValue(false)
    const wrapper = mount(MetricsDashboard)
    try {
      await flushPromises()
      await vi.advanceTimersByTimeAsync(60_000)
      expect(fetch).toHaveBeenCalledTimes(2)
      hidden.mockReturnValue(true)
      await vi.advanceTimersByTimeAsync(120_000)
      expect(fetch).toHaveBeenCalledTimes(2)
      hidden.mockReturnValue(false)
      document.dispatchEvent(new Event('visibilitychange'))
      await flushPromises()
      expect(fetch).toHaveBeenCalledTimes(3)
    } finally {
      wrapper.unmount()
      vi.useRealTimers()
    }
  })
})
