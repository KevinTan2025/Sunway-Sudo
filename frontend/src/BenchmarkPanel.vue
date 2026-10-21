<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import TimeSeriesChart from './TimeSeriesChart.vue'
import { byRun, parseBenchmarks, type BenchmarkDocument, type ConditionSummary } from './benchmarks'
import { formatValue } from './timeseries'

const results = ref<BenchmarkDocument | null>(null)
const error = ref('')
let controller: AbortController | undefined

const conditions = [
  ['http', 'direct', 'Direct upstream'],
  ['http', 'cold', 'Cold cache'],
  ['http', 'warm', 'Warm cache'],
] as const
const rows = computed(() => {
  const summary = results.value?.summary
  if (!summary) return []
  const list: { label: string; values: ConditionSummary; network?: boolean }[] = conditions.map(
    ([, name, label]) => ({ label, values: summary.http[name] }),
  )
  list.push({ label: 'iperf3 baseline', values: summary.iperf3.baseline, network: true })
  return list
})
const ttfb = computed(() =>
  byRun(
    results.value?.runs ?? [],
    conditions.map(([kind, name]) => [kind, name]),
    'ttfb_seconds',
  ),
)
const throughput = computed(() =>
  byRun(
    results.value?.runs ?? [],
    [...conditions.map(([kind, name]) => [kind, name] as const), ['iperf3', 'baseline']],
    'throughput_bits_per_second',
  ),
)
const lineLabels = [...conditions.map(([, , label]) => label), 'iperf3 baseline']
const lines = (values: (number | null)[][]) =>
  values.map((series, index) => ({
    key: lineLabels[index],
    label: lineLabels[index],
    values: series,
  }))
const seconds = (value: number | null) => (value === null ? '—' : formatValue(value, 'seconds'))
const bits = (value: number | null) => (value === null ? '—' : formatValue(value, 'bits'))

onMounted(async () => {
  controller = new AbortController()
  try {
    const response = await fetch('/api/v1/metrics/history?period=benchmarks', {
      signal: controller.signal,
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { Accept: 'application/json' },
    })
    if (!response.ok || !response.headers.get('content-type')?.includes('application/json'))
      throw new Error('Experiment results could not be loaded.')
    results.value = parseBenchmarks(await response.json())
  } catch (failure) {
    if (!controller.signal.aborted)
      error.value =
        failure instanceof Error ? failure.message : 'Experiment results could not be loaded.'
  }
})
onUnmounted(() => controller?.abort())
</script>

<template>
  <section class="benchmarks card" aria-labelledby="benchmarks-title">
    <div class="live-head">
      <div>
        <p class="eyebrow">Experiments</p>
        <h3 id="benchmarks-title">Cache performance experiments</h3>
        <p>
          The same checksum-verified object fetched straight from the upstream mirror, through a
          cold cache and through a warm cache, with an iperf3 network baseline. Failed and
          interrupted runs stay in the record and are left out of the medians.
        </p>
      </div>
    </div>
    <div v-if="error" class="notice notice-error" role="alert">
      <strong>Experiment results unavailable</strong>
      <p>{{ error }}</p>
    </div>
    <template v-else-if="results">
      <div v-if="!results.runs.length" class="benchmark-empty">
        <strong>No experiments recorded yet</strong>
        <p>
          Results appear here as runs are recorded: at least five runs per condition, spread across
          different times of day. Nothing is estimated in the meantime.
        </p>
      </div>
      <template v-else>
        <div class="table-wrap benchmark-table">
          <table>
            <caption class="sr-only">
              Median results per condition. Runs are successful, failed and interrupted counts.
            </caption>
            <thead>
              <tr>
                <th scope="col">Condition</th>
                <th scope="col" title="Successful / failed / interrupted runs">Runs</th>
                <th scope="col" title="Median time to first byte">First byte</th>
                <th scope="col" title="Median total download time">Download</th>
                <th scope="col" title="Median throughput">Throughput</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="row in rows" :key="row.label">
                <th scope="row">{{ row.label }}</th>
                <td class="tabular">
                  {{ row.values.ok }} / {{ row.values.failed }} / {{ row.values.interrupted }}
                </td>
                <td class="tabular">
                  {{ row.network ? 'n/a' : seconds(row.values.median_ttfb_seconds) }}
                </td>
                <td class="tabular">{{ seconds(row.values.median_total_seconds) }}</td>
                <td class="tabular">{{ bits(row.values.median_throughput_bits_per_second) }}</td>
              </tr>
            </tbody>
          </table>
        </div>
        <p class="benchmark-note">
          Runs are successful / failed / interrupted. Medians use successful runs only.
        </p>
        <div class="live-grid">
          <article class="live-card" data-chart="ttfb">
            <p class="small-label live-group">Latency</p>
            <TimeSeriesChart
              title="Time to first byte by run"
              unit="seconds"
              axis="run"
              :timestamps="ttfb.numbers"
              :lines="lines(ttfb.values)"
              note="Runs are numbered per condition in time order; failed runs leave a gap."
            />
          </article>
          <article class="live-card" data-chart="throughput-runs">
            <p class="small-label live-group">Throughput</p>
            <TimeSeriesChart
              title="Throughput by run"
              unit="bits"
              axis="run"
              :timestamps="throughput.numbers"
              :lines="lines(throughput.values)"
              note="Object size ÷ total download time; iperf3 shows raw network capacity."
            />
          </article>
        </div>
      </template>
      <p v-if="results.rejected" class="live-chart-note">
        {{ results.rejected }} recorded file{{ results.rejected === 1 ? '' : 's' }} did not match
        the experiment schema and {{ results.rejected === 1 ? 'is' : 'are' }} not shown.
      </p>
    </template>
  </section>
</template>
