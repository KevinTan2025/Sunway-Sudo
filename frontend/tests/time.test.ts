import { describe, expect, it } from 'vitest'
import { relativeTime } from '../src/time'

const now = Date.parse('2026-10-20T12:00:00Z')

describe('relative time reading aid', () => {
  it.each([
    ['2026-10-20T11:59:55Z', 'just now'],
    ['2026-10-20T11:59:30Z', '30 seconds ago'],
    ['2026-10-20T11:58:30Z', '1 minute ago'],
    ['2026-10-20T11:15:00Z', '45 minutes ago'],
    ['2026-10-20T07:00:00Z', '5 hours ago'],
    ['2026-10-19T11:00:00Z', 'yesterday'],
    ['2026-10-10T12:00:00Z', 'last week'],
    ['2026-09-29T12:00:00Z', '3 weeks ago'],
    ['2026-10-20T12:05:00Z', 'in 5 minutes'],
  ])('describes %s as "%s"', (value, expected) => {
    expect(relativeTime(value, now)).toBe(expected)
  })

  it('never invents a time for missing or invalid timestamps', () => {
    for (const value of [null, undefined, '', 'not a date'])
      expect(relativeTime(value, now)).toBe('Not recorded')
  })
})
