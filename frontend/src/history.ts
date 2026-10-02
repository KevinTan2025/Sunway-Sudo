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
export interface NetworkValues {
  peak_egress_bytes_per_second: number | null
  peak_ingress_bytes_per_second: number | null
  samples: number
  covered_seconds: number
}
export interface NetworkDay extends NetworkValues {
  date: string
  state: HistoryDay['state']
  reasons: string[]
}
export interface NetworkHistory {
  scope: 'configured_external_interfaces_all_host_protocols'
  interval_seconds: number
  max_interval_seconds: number
  collector: {
    state: 'not_configured' | 'baseline' | 'observed' | 'unavailable' | 'stale'
    last_collected_at: string | null
    last_sample_at: string | null
    reason: string | null
  }
  summary: NetworkValues & {
    coverage: 'missing' | 'partial' | 'complete'
    observed_days: number
    missing_days: number
  }
  days: NetworkDay[]
  notes: { rate: string; coverage: string }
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
  network: NetworkHistory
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
const measure = (value: unknown): number =>
  typeof value === 'number' &&
  Number.isFinite(value) &&
  value >= 0 &&
  value <= Number.MAX_SAFE_INTEGER
    ? value
    : invalid()
const maybeMeasure = (value: unknown): number | null => (value === null ? null : measure(value))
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
const reason = (value: unknown): string =>
  typeof value === 'string' && /^[a-z_]{1,80}$/.test(value) ? value : invalid()
function reasons(value: unknown): string[] {
  if (!Array.isArray(value) || value.length > 32) return invalid()
  return value.map(reason)
}
function networkValues(row: Record<string, unknown>): NetworkValues {
  const values = {
    peak_egress_bytes_per_second: maybeMeasure(row.peak_egress_bytes_per_second),
    peak_ingress_bytes_per_second: maybeMeasure(row.peak_ingress_bytes_per_second),
    samples: count(row.samples),
    covered_seconds: measure(row.covered_seconds),
  }
  if (
    values.samples === 0
      ? values.peak_egress_bytes_per_second !== null ||
        values.peak_ingress_bytes_per_second !== null ||
        values.covered_seconds !== 0
      : values.peak_egress_bytes_per_second === null ||
        values.peak_ingress_bytes_per_second === null ||
        values.covered_seconds <= 0
  )
    return invalid()
  return values
}
function networkHistory(input: unknown, dates: string[]): NetworkHistory {
  const row = object(input),
    collector = object(row.collector),
    summary = object(row.summary),
    notes = object(row.notes)
  const interval = count(row.interval_seconds),
    maximum = count(row.max_interval_seconds)
  if (interval < 1 || maximum < interval || maximum > 3600) return invalid()
  if (!Array.isArray(row.days) || row.days.length !== dates.length) return invalid()
  const days = row.days.map((item) => {
    const day = object(item)
    const parsed = {
      ...networkValues(day),
      date: date(day.date),
      state: choice(day.state, ['complete', 'partial', 'missing', 'future']),
      reasons: reasons(day.reasons),
    }
    if ((parsed.state === 'future' || parsed.state === 'missing') && parsed.samples !== 0)
      return invalid()
    return parsed
  })
  if (
    new Set(days.map((day) => day.date)).size !== days.length ||
    days.some((day) => !dates.includes(day.date)) ||
    typeof notes.rate !== 'string' ||
    typeof notes.coverage !== 'string'
  )
    return invalid()
  return {
    scope: choice(row.scope, ['configured_external_interfaces_all_host_protocols']),
    interval_seconds: interval,
    max_interval_seconds: maximum,
    collector: {
      state: choice(collector.state, [
        'not_configured',
        'baseline',
        'observed',
        'unavailable',
        'stale',
      ]),
      last_collected_at:
        collector.last_collected_at === null ? null : stamp(collector.last_collected_at),
      last_sample_at: collector.last_sample_at === null ? null : stamp(collector.last_sample_at),
      reason: collector.reason === null ? null : reason(collector.reason),
    },
    summary: {
      ...networkValues(summary),
      coverage: choice(summary.coverage, ['complete', 'partial', 'missing']),
      observed_days: count(summary.observed_days),
      missing_days: count(summary.missing_days),
    },
    days,
    notes: { rate: notes.rate, coverage: notes.coverage },
  }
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
    return {
      ...values(day),
      date: date(day.date),
      state: choice(day.state, ['complete', 'partial', 'missing', 'future']),
      observed_sources: count(day.observed_sources),
      expected_sources: count(day.expected_sources),
      reasons: reasons(day.reasons),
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
    network: networkHistory(
      row.network,
      days.map((day) => day.date),
    ),
  }
}
