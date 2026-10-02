export interface HistoryValues {
  requests: number | null
  download_bytes: number | null
  http_4xx: number | null
  http_5xx: number | null
  peak_completed_bytes_per_second: number | null
  peak_complete: boolean
}
export interface HistoryDay extends HistoryValues {
  date: string
  state: 'complete' | 'partial' | 'missing' | 'future'
  observed_sources: number
  expected_sources: number
  reasons: string[]
}
export interface HistoryDocument {
  period: 'month' | 'year'
  year: number
  month: number | null
  start: string
  end: string
  generated_at: string
  collector: { state: 'observed' | 'stale' | 'not_configured'; last_collected_at: string | null }
  summary: HistoryValues & {
    observed_days: number
    complete_days: number
    partial_days: number
    missing_days: number
    future_days: number
    coverage: 'complete' | 'partial' | 'missing'
  }
  days: HistoryDay[]
  notes: { peak: string; coverage: string }
}

const invalid = () => {
  throw new Error('The traffic history response is invalid.')
}
const object = (value: unknown): Record<string, unknown> =>
  value && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : invalid()
const count = (value: unknown): number =>
  typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : invalid()
const maybeCount = (value: unknown): number | null => (value === null ? null : count(value))
const bool = (value: unknown): boolean => (typeof value === 'boolean' ? value : invalid())
const date = (value: unknown): string =>
  typeof value === 'string' &&
  /^\d{4}-\d{2}-\d{2}$/.test(value) &&
  Number.isFinite(Date.parse(value))
    ? value
    : invalid()
const stamp = (value: unknown): string =>
  typeof value === 'string' && /(Z|\+00:00)$/.test(value) && Number.isFinite(Date.parse(value))
    ? value
    : invalid()
function choice<T extends string>(value: unknown, choices: readonly T[]): T {
  return typeof value === 'string' && choices.includes(value as T) ? (value as T) : invalid()
}
function values(row: Record<string, unknown>): HistoryValues {
  return {
    requests: maybeCount(row.requests),
    download_bytes: maybeCount(row.download_bytes),
    http_4xx: maybeCount(row.http_4xx),
    http_5xx: maybeCount(row.http_5xx),
    peak_completed_bytes_per_second: maybeCount(row.peak_completed_bytes_per_second),
    peak_complete: bool(row.peak_complete),
  }
}
export function parseHistory(input: unknown): HistoryDocument {
  const row = object(input),
    summary = object(row.summary),
    collector = object(row.collector),
    notes = object(row.notes)
  if (!Array.isArray(row.days) || row.days.length > 366) return invalid()
  const days = row.days.map((item) => {
    const day = object(item)
    if (
      !Array.isArray(day.reasons) ||
      day.reasons.length > 32 ||
      day.reasons.some((reason) => typeof reason !== 'string' || !/^[a-z_]{1,80}$/.test(reason))
    )
      return invalid()
    return {
      ...values(day),
      date: date(day.date),
      state: choice(day.state, ['complete', 'partial', 'missing', 'future']),
      observed_sources: count(day.observed_sources),
      expected_sources: count(day.expected_sources),
      reasons: day.reasons as string[],
    }
  })
  if (new Set(days.map((day) => day.date)).size !== days.length) return invalid()
  const month = row.month === null ? null : count(row.month)
  if (month !== null && (month < 1 || month > 12)) return invalid()
  if (typeof notes.peak !== 'string' || typeof notes.coverage !== 'string') return invalid()
  return {
    period: choice(row.period, ['month', 'year']),
    year: count(row.year),
    month,
    start: date(row.start),
    end: date(row.end),
    generated_at: stamp(row.generated_at),
    collector: {
      state: choice(collector.state, ['observed', 'stale', 'not_configured']),
      last_collected_at:
        collector.last_collected_at === null ? null : stamp(collector.last_collected_at),
    },
    summary: {
      ...values(summary),
      observed_days: count(summary.observed_days),
      complete_days: count(summary.complete_days),
      partial_days: count(summary.partial_days),
      missing_days: count(summary.missing_days),
      future_days: count(summary.future_days),
      coverage: choice(summary.coverage, ['complete', 'partial', 'missing']),
    },
    days,
    notes: { peak: notes.peak, coverage: notes.coverage },
  }
}
