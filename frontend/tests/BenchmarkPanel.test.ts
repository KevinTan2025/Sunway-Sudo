import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'

const charts = vi.hoisted(() => [] as { options: any; data: any[] }[])
vi.mock('uplot', () => ({
  default: class {
    width = 0
    cursor = { idx: null }
    constructor(options: any, data: any[]) {
      charts.push({ options, data })
    }
    setData() {}
    setSize() {}
    destroy() {}
    static tzDate = (date: Date) => date
  },
}))

import BenchmarkPanel from '../src/BenchmarkPanel.vue'
import { byRun, parseBenchmarks, type BenchmarkRun } from '../src/benchmarks'

const empty = {
  runs: 0,
  ok: 0,
  failed: 0,
  interrupted: 0,
  median_ttfb_seconds: null,
  median_total_seconds: null,
  median_throughput_bits_per_second: null,
}
function http(condition: string, status: string, ttfb: number | null, at: string) {
  return {
    kind: 'http',
    condition,
    client: 'lab-1',
    family: 'ipv4',
    started_at: at,
    status,
    commit: 'b'.repeat(40),
    object: { path: '/ubuntu/x.deb', bytes: 1000, sha256: 'a'.repeat(64) },
    ttfb_seconds: ttfb,
    total_seconds: ttfb === null ? null : 0.5,
    bytes: ttfb === null ? null : 1000,
    throughput_bits_per_second: ttfb === null ? null : 16000,
  }
}
function document(runs: unknown[] = [], summary: Record<string, unknown> = {}) {
  return {
    period: 'benchmarks',
    generated_at: '2026-11-02T06:00:00Z',
    runs,
    rejected: 0,
    summary: {
      http: { direct: empty, cold: empty, warm: empty, ...summary },
      iperf3: { baseline: empty },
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
afterEach(() => {
  vi.unstubAllGlobals()
  charts.length = 0
})

describe('experiment results', () => {
  it('numbers runs per condition and leaves failed runs as gaps', () => {
    const runs = parseBenchmarks(
      document([
        http('warm', 'ok', 0.01, '2026-11-02T01:00:00Z'),
        http('cold', 'ok', 0.4, '2026-11-02T02:00:00Z'),
        http('warm', 'failed', null, '2026-11-02T03:00:00Z'),
        http('warm', 'ok', 0.03, '2026-11-02T04:00:00Z'),
      ]),
    ).runs as BenchmarkRun[]
    const result = byRun(
      runs,
      [
        ['http', 'cold'],
        ['http', 'warm'],
      ],
      'ttfb_seconds',
    )
    expect(result.numbers).toEqual([1, 2, 3])
    expect(result.values).toEqual([
      [0.4, null, null],
      [0.01, null, 0.03],
    ])
  })

  it.each([
    ['another period', { period: 'live' }],
    ['inconsistent run counts', { summary: { http: { direct: { ...empty, runs: 1 } } } }],
    ['an unknown condition', { runs: [http('hot', 'ok', 0.1, '2026-11-02T01:00:00Z')] }],
  ])('rejects %s', (_, change) => {
    const base = document()
    const value =
      'summary' in change
        ? {
            ...base,
            summary: {
              ...base.summary,
              http: { ...base.summary.http, ...(change.summary as any).http },
            },
          }
        : { ...base, ...change }
    expect(() => parseBenchmarks(value)).toThrow('invalid')
  })

  it('shows an honest empty state before any run is recorded', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(() => response(document())),
    )
    const wrapper = mount(BenchmarkPanel)
    try {
      await flushPromises()
      expect(wrapper.text()).toContain('No experiments recorded yet')
      expect(wrapper.find('table').exists()).toBe(false)
      expect(charts).toHaveLength(0)
    } finally {
      wrapper.unmount()
    }
  })

  it('summarizes medians and charts runs with markers', async () => {
    const fetch = vi.fn((_url: string, _options?: RequestInit) =>
      response(
        document(
          [
            http('warm', 'ok', 0.012, '2026-11-02T01:00:00Z'),
            http('warm', 'interrupted', null, '2026-11-02T02:00:00Z'),
          ],
          {
            warm: {
              ...empty,
              runs: 2,
              ok: 1,
              interrupted: 1,
              median_ttfb_seconds: 0.012,
              median_total_seconds: 0.5,
              median_throughput_bits_per_second: 16000,
            },
          },
        ),
      ),
    )
    vi.stubGlobal('fetch', fetch)
    const wrapper = mount(BenchmarkPanel)
    try {
      await flushPromises()
      expect(fetch.mock.calls[0][0]).toBe('/api/v1/metrics/history?period=benchmarks')
      const warm = wrapper.findAll('tbody tr')[2]
      expect(warm.text()).toContain('Warm cache')
      expect(warm.text()).toContain('1 / 0 / 1')
      expect(warm.text()).toContain('12 ms')
      expect(warm.text()).toContain('16 kbps')
      expect(wrapper.findAll('tbody tr')[3].text()).toContain('n/a')
      expect(charts).toHaveLength(2)
      expect(charts[0].options.scales.x.time).toBe(false)
      expect(charts[0].options.series[3].points.show).toBe(true)
      expect(charts[1].data).toHaveLength(5)
    } finally {
      wrapper.unmount()
    }
  })

  it('reports an unavailable endpoint without inventing results', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(() => response({}, 503)),
    )
    const wrapper = mount(BenchmarkPanel)
    try {
      await flushPromises()
      expect(wrapper.find('[role="alert"]').text()).toContain('could not be loaded')
      expect(wrapper.text()).not.toContain('No experiments recorded yet')
    } finally {
      wrapper.unmount()
    }
  })
})
