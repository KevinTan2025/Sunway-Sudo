const units: [Intl.RelativeTimeFormatUnit, number][] = [
  ['year', 365 * 86_400],
  ['month', 30 * 86_400],
  ['week', 7 * 86_400],
  ['day', 86_400],
  ['hour', 3_600],
  ['minute', 60],
  ['second', 1],
]
const formatter = new Intl.RelativeTimeFormat('en', { numeric: 'auto' })

// A reading aid next to exact UTC times; never a replacement for missing timestamps.
export function relativeTime(value: string | null | undefined, now: number): string {
  const time = value ? Date.parse(value) : NaN
  if (!Number.isFinite(time)) return 'Not recorded'
  const seconds = Math.trunc((time - now) / 1000)
  if (Math.abs(seconds) < 10) return 'just now'
  for (const [unit, size] of units)
    if (Math.abs(seconds) >= size) return formatter.format(Math.trunc(seconds / size), unit)
  return 'just now'
}
