<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import RelativeTime from './RelativeTime.vue'
import TimeSeriesChart from './TimeSeriesChart.vue'
import {
  liveRanges,
  parseLive,
  windowLabel,
  type LiveDocument,
  type LiveRange,
  type SeriesName,
  type Unit,
} from './timeseries'

interface ChartSpec {
  id: string
  group: string
  title: string
  unit: Unit
  // Network rates arrive in bytes and ratios in 0-1; charts show bits and percent.
  scale?: number
  series: [SeriesName, string][]
  note: (window: string) => string
}
const specs: ChartSpec[] = [
  {
    id: 'requests',
    group: 'Traffic',
    title: 'Download requests',
    unit: 'perMinute',
    series: [
      ['requests_apt', 'APT'],
      ['requests_iso', 'ISO'],
      ['errors_4xx', '4xx responses'],
      ['errors_5xx', '5xx responses'],
    ],
    note: (window) =>
      `Nginx download log lines, counted when the collector reads them about once a minute; ${window} rate. Errors are part of both routes.`,
  },
  {
    id: 'throughput',
    group: 'Traffic',
    title: 'Download throughput',
    unit: 'bytes',
    series: [
      ['download_apt', 'APT'],
      ['download_iso', 'ISO'],
    ],
    note: (window) =>
      `Body bytes of completed GET responses (200 or 206); HEAD requests and errors are excluded. ${window} average.`,
  },
  {
    id: 'cache',
    group: 'Cache',
    title: 'Cache traffic',
    unit: 'bytes',
    series: [
      ['cache_served', 'Served to clients'],
      ['cache_upstream', 'Fetched upstream'],
    ],
    note: () =>
      'Apt-Cacher NG log records. They include local metadata checks and maintenance as well as client transfers.',
  },
  {
    id: 'reuse',
    group: 'Cache',
    title: 'Byte reuse',
    unit: 'percent',
    scale: 100,
    series: [['cache_reuse', 'Served without an upstream fetch']],
    note: (window) =>
      `1 − upstream ÷ served bytes in each ${window} window, never below 0, and empty while nothing is served. A byte measure, not a per-request hit rate.`,
  },
  {
    id: 'network',
    group: 'Network',
    title: 'Network throughput',
    unit: 'bits',
    scale: 8,
    series: [
      ['network_tx', 'Egress'],
      ['network_rx', 'Ingress'],
    ],
    note: (window) =>
      `Whole host, all protocols, on the configured external interface; ${window} average.`,
  },
  {
    id: 'host',
    group: 'Host',
    title: 'Host resources',
    unit: 'percent',
    scale: 100,
    series: [
      ['cpu', 'CPU'],
      ['memory', 'Memory'],
      ['disk_system', 'System disk'],
      ['disk_iso', 'ISO storage'],
      ['disk_apt', 'APT cache'],
    ],
    note: (window) =>
      `CPU is averaged over each ${window} window; memory and disk use are sampled at each step.`,
  },
]
const rangeLabels: Record<LiveRange, string> = {
  '1h': '1 hour',
  '6h': '6 hours',
  '24h': '24 hours',
  '7d': '7 days',
  '30d': '30 days',
}

const range = ref<LiveRange>('24h')
const live = ref<LiveDocument | null>(null)
const loading = ref(false)
const error = ref('')
let controller: AbortController | undefined
let timer: ReturnType<typeof setInterval> | undefined
let request = 0

const averaging = computed(() => (live.value ? windowLabel(live.value.step) : ''))
const charts = computed(() =>
  live.value
    ? specs.map((spec) => ({
        ...spec,
        noteText: spec.note(averaging.value),
        lines: spec.series.map(([key, label]) => ({
          key,
          label,
          values: live.value!.series[key],
          unavailable: live.value!.unavailable.includes(key),
        })),
      }))
    : [],
)
const trafficStale = computed(() => {
  const collected = live.value?.traffic_collected_at
  return (
    !!live.value &&
    (!collected || Date.parse(live.value.generated_at) - Date.parse(collected) > 180_000)
  )
})

async function refresh() {
  if (document.hidden) return
  controller?.abort()
  const token = ++request
  controller = new AbortController()
  const signal = controller.signal
  const timeout = window.setTimeout(
    () => controller?.signal === signal && controller.abort(),
    10_000,
  )
  loading.value = true
  try {
    const params = new URLSearchParams({ period: 'live', range: range.value })
    const response = await fetch(`/api/v1/metrics/history?${params}`, {
      signal,
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { Accept: 'application/json' },
    })
    if (!response.ok || !response.headers.get('content-type')?.includes('application/json'))
      throw new Error('Live metrics could not be loaded. Try again shortly.')
    const parsed = parseLive(await response.json())
    if (token !== request) return
    live.value = parsed
    error.value = ''
  } catch (failure) {
    if (token === request)
      error.value = signal.aborted
        ? 'The live metrics request timed out.'
        : failure instanceof Error
          ? failure.message
          : 'Live metrics could not be loaded.'
  } finally {
    window.clearTimeout(timeout)
    if (token === request) loading.value = false
  }
}
function select(value: LiveRange) {
  if (value === range.value) return
  range.value = value
  refresh()
}
const visibility = () => {
  if (!document.hidden) refresh()
}
onMounted(() => {
  refresh()
  timer = setInterval(refresh, 60_000)
  document.addEventListener('visibilitychange', visibility)
})
onUnmounted(() => {
  request++
  controller?.abort()
  clearInterval(timer)
  document.removeEventListener('visibilitychange', visibility)
})
</script>

<template>
  <section class="live-metrics card" aria-labelledby="live-title">
    <div class="live-head">
      <div>
        <p class="eyebrow">Live · refreshed every minute</p>
        <h3 id="live-title">Live service metrics</h3>
        <p>
          Line charts from the service’s private Prometheus. Gaps are periods without samples;
          nothing unmeasured is drawn as zero. Drag across a chart to zoom, double-click to reset.
          Times are UTC.
        </p>
      </div>
      <div class="live-controls">
        <div class="segmented" role="group" aria-label="Time range">
          <button
            v-for="item in liveRanges"
            :key="item"
            type="button"
            :aria-pressed="range === item"
            :aria-label="rangeLabels[item]"
            @click="select(item)"
          >
            {{ item }}
          </button>
        </div>
        <p class="live-updated" aria-live="polite">
          <span v-if="loading && !live">Loading…</span>
          <template v-else-if="live">Updated <RelativeTime :value="live.generated_at" /></template>
        </p>
      </div>
    </div>
    <div v-if="error" class="notice notice-error" role="alert">
      <strong>Live metrics unavailable</strong>
      <p>{{ error }}</p>
    </div>
    <div v-else-if="live?.state === 'unavailable'" class="notice notice-warning" role="status">
      <strong>The metrics store did not answer</strong>
      <p>Charts return on the next refresh; no values are shown in the meantime.</p>
    </div>
    <div v-else-if="trafficStale" class="notice notice-warning" role="status">
      <strong>Traffic counters are not current</strong>
      <p>
        Request, throughput and cache lines stop where collection stopped<span
          v-if="live?.traffic_collected_at"
        >
          (last collected <RelativeTime :value="live.traffic_collected_at" />)</span
        >.
      </p>
    </div>
    <div v-if="charts.length" class="live-grid" :class="{ 'is-refreshing': loading }">
      <article v-for="chart in charts" :key="chart.id" class="live-card" :data-chart="chart.id">
        <p class="small-label live-group">{{ chart.group }}</p>
        <TimeSeriesChart
          :title="chart.title"
          :unit="chart.unit"
          :scale="chart.scale"
          :timestamps="live!.timestamps"
          :lines="chart.lines"
          :note="chart.noteText"
        />
      </article>
    </div>
    <div v-else-if="loading" class="live-grid" aria-hidden="true">
      <span v-for="spec in specs" :key="spec.id" class="skeleton live-skeleton"></span>
    </div>
  </section>
</template>
