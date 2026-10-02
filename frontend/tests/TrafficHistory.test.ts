import { mount, flushPromises } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import TrafficHistory from '../src/TrafficHistory.vue'
import { parseHistory, type HistoryDocument } from '../src/history'

function snapshot(): HistoryDocument {
  const counts = {
    requests: 3,
    download_bytes: 1024,
    http_4xx: 1,
    http_5xx: 0,
    peak_completed_bytes_per_second: 512,
    peak_complete: true,
  }
  const missing = {
    requests: null,
    download_bytes: null,
    http_4xx: null,
    http_5xx: null,
    peak_completed_bytes_per_second: null,
    peak_complete: false,
    observed_sources: 0,
    expected_sources: 3,
    reasons: [],
  }
  const networkMissing = {
    peak_egress_bytes_per_second: null,
    peak_ingress_bytes_per_second: null,
    samples: 0,
    covered_seconds: 0,
    reasons: [],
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
        ...missing,
        date: '2026-10-01',
        state: 'missing',
      },
      {
        ...missing,
        date: '2026-10-03',
        state: 'future',
      },
    ],
    notes: {
      peak: 'Response-completion-second estimate; not sampled network throughput.',
      coverage:
        'Counts include only observed dedicated download logs; missing days are not zero or uptime.',
    },
    network: {
      scope: 'configured_external_interfaces_all_host_protocols',
      interval_seconds: 60,
      max_interval_seconds: 90,
      collector: {
        state: 'observed',
        last_collected_at: '2026-10-02T09:59:00Z',
        last_sample_at: '2026-10-02T09:59:00Z',
        reason: null,
      },
      summary: {
        peak_egress_bytes_per_second: 1024.25,
        peak_ingress_bytes_per_second: 128,
        samples: 2,
        covered_seconds: 120.5,
        coverage: 'partial',
        observed_days: 1,
        missing_days: 1,
      },
      days: [
        {
          date: '2026-10-02',
          state: 'partial',
          peak_egress_bytes_per_second: 1024.25,
          peak_ingress_bytes_per_second: 128,
          samples: 2,
          covered_seconds: 120.5,
          reasons: ['baseline_required'],
        },
        { ...networkMissing, date: '2026-10-01', state: 'missing' },
        { ...networkMissing, date: '2026-10-03', state: 'future' },
      ],
      notes: {
        rate: 'Counter changes divided by the actual interval duration.',
        coverage: 'Missing network intervals are not zero traffic.',
      },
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
  it('shows actual network rates separately from log totals and missing or future days', async () => {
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
        '8.19 kbps',
      ])
      expect(wrapper.text()).toContain('not an uptime percentage')
      const rows = wrapper.findAll('tbody tr')
      expect(rows[1].text()).toContain('Not observed')
      expect(rows[1].text()).not.toContain('0 B')
      expect(rows[2].text()).toContain('future')
      expect(rows[2].text()).toContain('Not observed')
      expect(rows[2].text()).not.toContain('0 bps')
      expect(wrapper.text()).toContain('approximately 60s samples')
      expect(wrapper.text()).toContain('All host protocols; not HTTPS-only')
      expect(wrapper.text()).toContain('not an instantaneous wire peak')
      expect(wrapper.get('[data-testid="network-coverage"]').text()).toContain(
        '120.5 seconds covered',
      )
      expect(wrapper.get('[data-testid="network-peak"]').text()).not.toContain('512')
      expect(
        wrapper
          .get('[aria-label="Daily traffic records, scroll horizontally on small screens"]')
          .attributes('tabindex'),
      ).toBe('0')
      expect(wrapper.get('details > summary').text()).toBe('Daily records for 2026-10')
    } finally {
      wrapper.unmount()
    }
  })

  it('retains actual historical peaks when current network sampling is stale', async () => {
    const data = snapshot()
    data.collector.state = 'stale'
    data.summary.peak_complete = false
    data.network.collector.state = 'stale'
    data.network.collector.reason = 'sample_gap'
    vi.stubGlobal(
      'fetch',
      vi.fn(() => response(data)),
    )
    const wrapper = mount(TrafficHistory)
    try {
      await flushPromises()
      expect(wrapper.text()).toContain('The collector is stale')
      expect(wrapper.findAll('.metric-value')[0].text()).toBe('3')
      expect(wrapper.findAll('.metric-value')[3].text()).toBe('8.19 kbps')
      expect(wrapper.text()).toContain('Network sampling is stale')
      expect(wrapper.text()).toContain('sample gap')
      expect(wrapper.text()).toContain('Retained network peaks are still shown')
    } finally {
      wrapper.unmount()
    }
  })

  it.each([
    ['baseline', 'baseline_required', 'Waiting for a second valid network counter sample'],
    ['baseline', 'counter_reset', 'counter reset'],
    ['baseline', 'boot_changed', 'boot changed'],
    ['unavailable', 'exporter_unavailable', 'Network sampling is unavailable'],
    ['not_configured', 'not_configured', 'Network sampling has not been configured'],
  ] as const)('does not invent zero throughput for %s/%s', async (state, reason, message) => {
    const data = snapshot()
    data.network.collector.state = state
    data.network.collector.reason = reason
    data.network.summary = {
      peak_egress_bytes_per_second: null,
      peak_ingress_bytes_per_second: null,
      samples: 0,
      covered_seconds: 0,
      coverage: 'missing',
      observed_days: 0,
      missing_days: 2,
    }
    data.network.days[0] = {
      ...data.network.days[1],
      date: '2026-10-02',
      reasons: [reason],
    }
    vi.stubGlobal(
      'fetch',
      vi.fn(() => response(data)),
    )
    const wrapper = mount(TrafficHistory)
    try {
      await flushPromises()
      expect(wrapper.text()).toContain(message)
      expect(wrapper.get('[data-testid="network-peak"] .metric-value').text()).toBe('Not observed')
      expect(wrapper.get('[data-testid="network-peak"]').text()).not.toContain('0 bps')
      expect(wrapper.findAll('.metric-value')[0].text()).toBe('3')
    } finally {
      wrapper.unmount()
    }
  })

  it('shows zero only when the response contains accepted zero-delta intervals', async () => {
    const data = snapshot()
    data.network.summary.peak_egress_bytes_per_second = 0
    data.network.days[0].peak_egress_bytes_per_second = 0
    vi.stubGlobal(
      'fetch',
      vi.fn(() => response(data)),
    )
    const wrapper = mount(TrafficHistory)
    try {
      await flushPromises()
      expect(wrapper.get('[data-testid="network-peak"] .metric-value').text()).toBe('0 bps')
      expect(wrapper.findAll('tbody tr')[0].text()).toContain('0 bps')
      expect(wrapper.findAll('tbody tr')[1].text()).not.toContain('0 bps')
    } finally {
      wrapper.unmount()
    }
  })

  it('displays the returned year maximum without adding daily network rates', async () => {
    const monthly = snapshot(),
      yearly = snapshot()
    yearly.period = 'year'
    yearly.month = null
    yearly.start = '2026-01-01'
    yearly.end = '2027-01-01'
    yearly.network.summary.peak_egress_bytes_per_second = 2000
    yearly.network.summary.samples = 4
    yearly.network.summary.covered_seconds = 240
    yearly.network.summary.observed_days = 2
    yearly.network.summary.missing_days = 272
    yearly.network.days[0].peak_egress_bytes_per_second = 1000
    yearly.network.days[1] = {
      ...yearly.network.days[0],
      date: '2026-10-01',
      peak_egress_bytes_per_second: 2000,
    }
    const fetch = vi
      .fn()
      .mockImplementationOnce(() => response(monthly))
      .mockImplementationOnce(() => response(yearly))
    vi.stubGlobal('fetch', fetch)
    const wrapper = mount(TrafficHistory)
    try {
      await flushPromises()
      await wrapper.findAll('select')[0].setValue('year')
      await wrapper.get('form').trigger('submit')
      await flushPromises()
      expect(fetch.mock.calls[1][0]).toContain('period=year')
      expect(fetch.mock.calls[1][0]).not.toContain('month=')
      expect(wrapper.get('[data-testid="network-peak"] .metric-value').text()).toBe('16 kbps')
      expect(wrapper.findAll('tbody tr')[0].text()).toContain('8 kbps')
      expect(wrapper.findAll('tbody tr')[1].text()).toContain('16 kbps')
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

  it.each([-1, Number.NaN, Number.POSITIVE_INFINITY])('rejects invalid network rate %s', (rate) => {
    const data = snapshot()
    data.network.summary.peak_egress_bytes_per_second = rate
    expect(() => parseHistory(data)).toThrow('invalid')
  })

  it('rejects a numeric network peak with no samples and mismatched day identities', () => {
    const unsampled = snapshot()
    unsampled.network.summary.samples = 0
    unsampled.network.summary.covered_seconds = 0
    expect(() => parseHistory(unsampled)).toThrow('invalid')
    const mismatch = snapshot()
    mismatch.network.days[0].date = '2026-10-04'
    expect(() => parseHistory(mismatch)).toThrow('invalid')
    const duplicate = snapshot()
    duplicate.network.days[1].date = duplicate.network.days[0].date
    expect(() => parseHistory(duplicate)).toThrow('invalid')
  })

  it.each(['missing', 'future'] as const)('rejects invented rates on a %s network day', (state) => {
    const data = snapshot()
    data.network.days[0].state = state
    expect(() => parseHistory(data)).toThrow('invalid')
  })
})
