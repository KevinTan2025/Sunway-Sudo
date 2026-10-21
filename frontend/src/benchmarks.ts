export const httpConditions = ['direct', 'cold', 'warm'] as const
export type HttpCondition = (typeof httpConditions)[number]
export interface BenchmarkRun {
  kind: 'http' | 'iperf3'
  condition: HttpCondition | 'baseline'
  client: string
  family: 'ipv4' | 'ipv6'
  started_at: string
  status: 'ok' | 'failed' | 'interrupted'
  ttfb_seconds: number | null
  total_seconds: number | null
  throughput_bits_per_second: number | null
}
export interface ConditionSummary {
  runs: number
  ok: number
  failed: number
  interrupted: number
  median_ttfb_seconds: number | null
  median_total_seconds: number | null
  median_throughput_bits_per_second: number | null
}
export interface BenchmarkDocument {
  generated_at: string
  runs: BenchmarkRun[]
  rejected: number
  summary: { http: Record<HttpCondition, ConditionSummary>; iperf3: { baseline: ConditionSummary } }
}

const invalid = () => {
  throw new Error('The experiment response is invalid.')
}
const object = (value: unknown): Record<string, unknown> =>
  value && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : invalid()
const count = (value: unknown): number =>
  typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : invalid()
const measure = (value: unknown): number | null =>
  value === null
    ? null
    : typeof value === 'number' && Number.isFinite(value) && value >= 0
      ? value
      : invalid()
const stamp = (value: unknown): string =>
  typeof value === 'string' && /Z$/.test(value) && Number.isFinite(Date.parse(value))
    ? value
    : invalid()
function choice<T extends string>(value: unknown, choices: readonly T[]): T {
  return typeof value === 'string' && choices.includes(value as T) ? (value as T) : invalid()
}
function condition(value: unknown): ConditionSummary {
  const row = object(value)
  const parsed = {
    runs: count(row.runs),
    ok: count(row.ok),
    failed: count(row.failed),
    interrupted: count(row.interrupted),
    median_ttfb_seconds: measure(row.median_ttfb_seconds),
    median_total_seconds: measure(row.median_total_seconds),
    median_throughput_bits_per_second: measure(row.median_throughput_bits_per_second),
  }
  return parsed.ok + parsed.failed + parsed.interrupted === parsed.runs ? parsed : invalid()
}

export function parseBenchmarks(input: unknown): BenchmarkDocument {
  const row = object(input),
    summary = object(row.summary),
    http = object(summary.http)
  if (row.period !== 'benchmarks' || !Array.isArray(row.runs) || row.runs.length > 1000)
    return invalid()
  const runs = row.runs.map((value): BenchmarkRun => {
    const run = object(value)
    const kind = choice(run.kind, ['http', 'iperf3'])
    return {
      kind,
      condition:
        kind === 'http'
          ? choice(run.condition, httpConditions)
          : choice(run.condition, ['baseline']),
      client:
        typeof run.client === 'string' && /^[a-z0-9-]{1,40}$/.test(run.client)
          ? run.client
          : invalid(),
      family: choice(run.family, ['ipv4', 'ipv6']),
      started_at: stamp(run.started_at),
      status: choice(run.status, ['ok', 'failed', 'interrupted']),
      ttfb_seconds: measure(run.ttfb_seconds),
      total_seconds: measure(run.total_seconds),
      throughput_bits_per_second: measure(run.throughput_bits_per_second),
    }
  })
  return {
    generated_at: stamp(row.generated_at),
    runs,
    rejected: count(row.rejected),
    summary: {
      http: {
        direct: condition(http.direct),
        cold: condition(http.cold),
        warm: condition(http.warm),
      },
      iperf3: { baseline: condition(object(summary.iperf3).baseline) },
    },
  }
}

// Runs are numbered per condition in time order; a failed run keeps its number as a gap.
export function byRun(
  runs: BenchmarkRun[],
  groups: readonly (readonly [BenchmarkRun['kind'], BenchmarkRun['condition']])[],
  measure: 'ttfb_seconds' | 'throughput_bits_per_second',
): { numbers: number[]; values: (number | null)[][] } {
  const selected = groups.map(([kind, name]) =>
    runs.filter((run) => run.kind === kind && run.condition === name),
  )
  const length = Math.max(0, ...selected.map((group) => group.length))
  return {
    numbers: Array.from({ length }, (_, index) => index + 1),
    values: selected.map((group) =>
      Array.from({ length }, (_, index) =>
        group[index]?.status === 'ok' ? group[index][measure] : null,
      ),
    ),
  }
}
