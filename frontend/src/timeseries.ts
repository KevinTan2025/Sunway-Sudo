export const liveRanges = ['1h', '6h', '24h', '7d', '30d'] as const
export type LiveRange = (typeof liveRanges)[number]
const rangeSteps: Record<LiveRange, [number, number]> = {
  '1h': [3600, 60],
  '6h': [21600, 60],
  '24h': [86400, 300],
  '7d': [604800, 1800],
  '30d': [2592000, 7200],
}
export const seriesNames = [
  'requests_apt',
  'requests_iso',
  'errors_4xx',
  'errors_5xx',
  'download_apt',
  'download_iso',
  'cache_served',
  'cache_upstream',
  'cache_reuse',
  'network_tx',
  'network_rx',
  'cpu',
  'memory',
  'disk_system',
  'disk_iso',
  'disk_apt',
] as const
export type SeriesName = (typeof seriesNames)[number]
const ratios: readonly SeriesName[] = [
  'cache_reuse',
  'cpu',
  'memory',
  'disk_system',
  'disk_iso',
  'disk_apt',
]
export type Values = (number | null)[]
export interface LiveDocument {
  range: LiveRange
  state: 'ok' | 'partial' | 'unavailable'
  generated_at: string
  start: number
  end: number
  step: number
  timestamps: number[]
  series: Record<SeriesName, Values>
  unavailable: SeriesName[]
  traffic_collected_at: string | null
}

const invalid = () => {
  throw new Error('The live metrics response is invalid.')
}
const object = (value: unknown): Record<string, unknown> =>
  value && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : invalid()
const integer = (value: unknown): number =>
  typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : invalid()
const stamp = (value: unknown): string =>
  typeof value === 'string' && /(Z|\+00:00)$/.test(value) && Number.isFinite(Date.parse(value))
    ? value
    : invalid()
function choice<T extends string>(value: unknown, choices: readonly T[]): T {
  return typeof value === 'string' && choices.includes(value as T) ? (value as T) : invalid()
}

export function parseLive(input: unknown): LiveDocument {
  const row = object(input),
    series = object(row.series)
  if (row.period !== 'live') return invalid()
  const range = choice(row.range, liveRanges)
  const [span, expected] = rangeSteps[range]
  const start = integer(row.start),
    end = integer(row.end),
    step = integer(row.step)
  if (step !== expected || end - start !== span || end % step) return invalid()
  if (!Array.isArray(row.timestamps) || row.timestamps.length !== span / step + 1) return invalid()
  const timestamps = row.timestamps.map(integer)
  if (timestamps.some((value, index) => value !== start + index * step)) return invalid()
  if (Object.keys(series).length !== seriesNames.length) return invalid()
  const parsed = Object.fromEntries(
    seriesNames.map((name) => {
      const values = series[name]
      if (!Array.isArray(values) || values.length !== timestamps.length) return invalid()
      const limit = ratios.includes(name) ? 1 : Number.MAX_SAFE_INTEGER
      return [
        name,
        values.map((value) =>
          value === null
            ? null
            : typeof value === 'number' && Number.isFinite(value) && value >= 0 && value <= limit
              ? value
              : invalid(),
        ),
      ]
    }),
  ) as Record<SeriesName, Values>
  if (!Array.isArray(row.unavailable) || row.unavailable.length > seriesNames.length)
    return invalid()
  return {
    range,
    state: choice(row.state, ['ok', 'partial', 'unavailable']),
    generated_at: stamp(row.generated_at),
    start,
    end,
    step,
    timestamps,
    series: parsed,
    unavailable: row.unavailable.map((name) => choice(name, seriesNames)),
    traffic_collected_at:
      row.traffic_collected_at === null ? null : stamp(row.traffic_collected_at),
  }
}

export type Unit = 'perMinute' | 'bytes' | 'bits' | 'percent' | 'seconds'

function compact(value: number, units: string[], base: number) {
  const index =
    value > 0 ? Math.min(Math.floor(Math.log(value) / Math.log(base)), units.length - 1) : 0
  const unit = Math.max(0, index)
  const scaled = value / base ** unit
  return `${scaled.toLocaleString('en', { maximumFractionDigits: scaled < 10 ? 1 : 0 })} ${units[unit]}`
}
export function formatValue(value: number | null | undefined, unit: Unit): string {
  if (value == null) return 'No data'
  switch (unit) {
    case 'perMinute':
      return `${value.toLocaleString('en', { maximumFractionDigits: value < 10 ? 2 : 0 })}/min`
    case 'bytes':
      return compact(value, ['B/s', 'KiB/s', 'MiB/s', 'GiB/s', 'TiB/s'], 1024)
    case 'bits':
      return compact(value, ['bps', 'kbps', 'Mbps', 'Gbps', 'Tbps'], 1000)
    case 'percent':
      return `${value.toLocaleString('en', { maximumFractionDigits: value < 10 ? 1 : 0 })}%`
    case 'seconds':
      return value < 1
        ? `${(value * 1000).toLocaleString('en', { maximumFractionDigits: value < 0.01 ? 1 : 0 })} ms`
        : `${value.toLocaleString('en', { maximumFractionDigits: 2 })} s`
  }
}

export interface SeriesSummary {
  latest: number | null
  min: number | null
  max: number | null
  coverage: number
}
export function summarize(values: Values): SeriesSummary {
  const present = values.filter((value): value is number => value !== null)
  return {
    latest: [...values].reverse().find((value) => value !== null) ?? null,
    min: present.length ? Math.min(...present) : null,
    max: present.length ? Math.max(...present) : null,
    coverage: values.length ? present.length / values.length : 0,
  }
}

const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']
// 24-hour UTC ticks; a day boundary or a day-sized step shows the date instead.
export function timeTick(seconds: number, increment: number): string {
  const date = new Date(seconds * 1000)
  const clock = date.toISOString().slice(11, 16)
  return increment >= 86400 || clock === '00:00'
    ? `${months[date.getUTCMonth()]} ${date.getUTCDate()}`
    : clock
}

// Averaging windows mirror the backend: at least five minutes, otherwise one step.
export function windowLabel(step: number): string {
  const seconds = Math.max(step, 300)
  return seconds >= 3600 ? `${seconds / 3600}-hour` : `${seconds / 60}-minute`
}
