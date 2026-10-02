import { mount, flushPromises } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import TrafficHistory from '../src/TrafficHistory.vue'
import { parseHistory } from '../src/history'

function snapshot() {
  const counts = {
    requests: 3,
    download_bytes: 1024,
    http_4xx: 1,
    http_5xx: 0,
    peak_completed_bytes_per_second: 512,
    peak_complete: true,
  }
  return {
    period: 'month',
    year: 2026,
    month: 10,
    start: '2026-10-01',
    end: '2026-11-01',
    generated_at: '2026-10-02T10:00:00Z',
    collector: { state: 'observed', last_collected_at: '2026-10-02T09:59:00Z' },
    summary: {
      ...counts,
      observed_days: 1,
      complete_days: 0,
      partial_days: 1,
      missing_days: 1,
      future_days: 29,
      coverage: 'partial',
    },
    days: [
      {
        ...counts,
        date: '2026-10-02',
        state: 'partial',
        observed_sources: 3,
        expected_sources: 3,
        reasons: ['initial_partial'],
      },
      {
        requests: null,
        download_bytes: null,
        http_4xx: null,
        http_5xx: null,
        peak_completed_bytes_per_second: null,
        peak_complete: false,
        date: '2026-10-01',
        state: 'missing',
        observed_sources: 0,
        expected_sources: 3,
        reasons: [],
      },
    ],
    notes: {
      peak: 'Response-completion-second estimate; not sampled network throughput.',
      coverage:
        'Counts include only observed dedicated download logs; missing days are not zero or uptime.',
    },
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
afterEach(() => vi.unstubAllGlobals())

describe('persistent traffic history', () => {
  it('shows partial totals, real zero errors, missing days and peak limitations separately', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(() => response(snapshot())),
    )
    const wrapper = mount(TrafficHistory)
    try {
      await flushPromises()
      expect(wrapper.text()).toContain('Partial observations')
      expect(wrapper.text()).toContain('1 missing, 29 future')
      expect(wrapper.findAll('.metric-value').map((card) => card.text())).toEqual([
        '3',
        '1 KiB',
        '1 / 0',
        '512 B/s',
      ])
      expect(wrapper.text()).toContain('not an uptime percentage')
      const rows = wrapper.findAll('tbody tr')
      expect(rows[1].text()).toContain('Not observed')
      expect(rows[1].text()).not.toContain('0 B')
      expect(wrapper.text()).toContain('not sampled network throughput')
    } finally {
      wrapper.unmount()
    }
  })

  it('retains historical totals when the current collector is stale and hides incomplete peaks', async () => {
    const data = snapshot()
    data.collector.state = 'stale'
    data.summary.peak_complete = false
    vi.stubGlobal(
      'fetch',
      vi.fn(() => response(data)),
    )
    const wrapper = mount(TrafficHistory)
    try {
      await flushPromises()
      expect(wrapper.text()).toContain('The collector is stale')
      expect(wrapper.findAll('.metric-value')[0].text()).toBe('3')
      expect(wrapper.findAll('.metric-value')[3].text()).toBe('Not observed')
    } finally {
      wrapper.unmount()
    }
  })

  it('uses same-origin authentication and requests a year without reusing an old month report', async () => {
    const fetch = vi.fn((_url: string, _options?: RequestInit) => response(snapshot()))
    vi.stubGlobal('fetch', fetch)
    const wrapper = mount(TrafficHistory)
    try {
      await flushPromises()
      expect(fetch.mock.calls[0][1]).toMatchObject({
        credentials: 'same-origin',
        cache: 'no-store',
      })
      await wrapper.findAll('select')[0].setValue('year')
      fetch.mockImplementation(() => response({}, 503))
      await wrapper.get('form').trigger('submit')
      await flushPromises()
      expect(fetch.mock.calls[1][0]).toContain('period=year')
      expect(fetch.mock.calls[1][0]).not.toContain('month=')
      expect(wrapper.find('[role="alert"]').text()).toContain('Traffic history is unavailable')
      expect(wrapper.find('.history-metrics').exists()).toBe(false)
    } finally {
      wrapper.unmount()
    }
  })

  it('rejects negative or fabricated numeric fields and duplicate dates', () => {
    const bad = snapshot()
    bad.summary.requests = -1
    expect(() => parseHistory(bad)).toThrow('invalid')
    const missing = snapshot()
    delete (missing.summary as Partial<typeof missing.summary>).requests
    expect(() => parseHistory(missing)).toThrow('invalid')
    const duplicate = snapshot()
    duplicate.days.push(duplicate.days[0])
    expect(() => parseHistory(duplicate)).toThrow('invalid')
  })
})
