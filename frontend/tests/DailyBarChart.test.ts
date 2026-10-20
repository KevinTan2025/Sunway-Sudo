import { describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import DailyBarChart from '../src/DailyBarChart.vue'
import type { HistoryDay } from '../src/history'

const day = (
  date: string,
  state: HistoryDay['state'],
  download_bytes: number | null,
): HistoryDay => ({
  date,
  state,
  download_bytes,
  requests: download_bytes == null ? null : 1,
  http_4xx: null,
  http_5xx: null,
  peak_completed_bytes_per_second: null,
  peak_complete: false,
  observed_sources: state === 'complete' ? 2 : state === 'partial' ? 1 : 0,
  expected_sources: 2,
  reasons: [],
})

describe('daily download chart', () => {
  it('draws missing and future days as placeholders, never as zero traffic', () => {
    const wrapper = mount(DailyBarChart, {
      props: {
        range: '2026-10',
        days: [
          day('2026-10-01', 'missing', null),
          day('2026-10-02', 'complete', 0),
          day('2026-10-03', 'partial', 2048),
          day('2026-10-04', 'future', null),
        ],
      },
    })
    const titles = wrapper.findAll('title').map((title) => title.text())
    expect(titles).toEqual([
      '2026-10-01 · not observed',
      '2026-10-02 · 0 B',
      '2026-10-03 · 2 KiB · partial coverage',
      '2026-10-04 · future day',
    ])
    expect(wrapper.findAll('.bar-missing')).toHaveLength(1)
    expect(wrapper.findAll('.bar-future')).toHaveLength(1)
    expect(wrapper.find('.bar-partial').attributes('height')).not.toBe('0')
    expect(wrapper.get('svg').attributes('aria-label')).toBe(
      'Daily download bytes for 2026-10: peak 2 KiB; 1 complete, 1 partial, 1 missing and 1 future days.',
    )
    expect(wrapper.text()).toContain('Peak 2 KiB')
  })

  it('reports no peak rather than a zero peak when every day is unobserved', () => {
    const wrapper = mount(DailyBarChart, {
      props: { range: '2026-11', days: [day('2026-11-01', 'missing', null)] },
    })
    expect(wrapper.text()).toContain('No observed days')
    expect(wrapper.text()).not.toContain('0 B')
    expect(wrapper.findAll('.bar-complete, .bar-partial')).toHaveLength(0)
  })
})
