<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import DailyBarChart from './DailyBarChart.vue'
import { parseHistory, type HistoryDocument, type NetworkDay } from './history'
import { formatBytes, formatTime } from './status'

const now = new Date()
const period = ref<'month' | 'year'>('month')
const year = ref(now.getUTCFullYear())
const month = ref(now.getUTCMonth() + 1)
const history = ref<HistoryDocument | null>(null)
const loading = ref(false)
const error = ref('')
let controller: AbortController | undefined
let request = 0
const summary = computed(() => history.value?.summary)
const network = computed(() => history.value?.network)
const networkDays = computed<Record<string, NetworkDay>>(() =>
  Object.fromEntries(history.value?.network.days.map((day) => [day.date, day]) ?? []),
)
const networkCollectorMessage = computed(() => {
  switch (network.value?.collector.state) {
    case 'baseline':
      return 'Waiting for a second valid network counter sample.'
    case 'unavailable':
      return 'Network sampling is unavailable.'
    case 'stale':
      return 'Network sampling is stale.'
    case 'not_configured':
      return 'Network sampling has not been configured.'
    default:
      return ''
  }
})
const range = computed(() =>
  history.value
    ? history.value.period === 'year'
      ? String(history.value.year)
      : `${history.value.year}-${String(history.value.month).padStart(2, '0')}`
    : '',
)
const number = (value: number | null | undefined) =>
  value == null ? 'Not observed' : value.toLocaleString('en')
const bytes = (value: number | null | undefined) =>
  value == null ? 'Not observed' : formatBytes(value)
const bitrate = (value: number | null | undefined) => {
  if (value == null) return 'Not observed'
  const bits = value * 8
  const units = ['bps', 'kbps', 'Mbps', 'Gbps', 'Tbps', 'Pbps']
  const index = bits > 0 ? Math.min(Math.floor(Math.log10(bits) / 3), units.length - 1) : 0
  const unit = Math.max(0, index)
  const rate = bits / 1000 ** unit
  return `${rate.toLocaleString('en', { maximumFractionDigits: rate < 1 ? 6 : 2 })} ${units[unit]}`
}
const reasonText = (reason: string) => reason.replaceAll('_', ' ')

async function refresh() {
  controller?.abort()
  const token = ++request
  controller = new AbortController()
  const signal = controller.signal
  const timeout = window.setTimeout(
    () => controller?.signal === signal && controller.abort(),
    10_000,
  )
  loading.value = true
  error.value = ''
  history.value = null
  try {
    const params = new URLSearchParams({ period: period.value, year: String(year.value) })
    if (period.value === 'month') params.set('month', String(month.value))
    const response = await fetch(`/api/v1/metrics/history?${params}`, {
      signal,
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { Accept: 'application/json' },
    })
    if (!response.ok || !response.headers.get('content-type')?.includes('application/json'))
      throw new Error('Traffic history is unavailable. Check your login and try again.')
    const parsed = parseHistory(await response.json())
    if (token === request) history.value = parsed
  } catch (failure) {
    if (token === request)
      error.value = signal.aborted
        ? 'The history request timed out. Try again.'
        : failure instanceof Error
          ? failure.message
          : 'Traffic history is unavailable.'
  } finally {
    window.clearTimeout(timeout)
    if (token === request) loading.value = false
  }
}
onMounted(refresh)
onUnmounted(() => {
  request++
  controller?.abort()
})
</script>

<template>
  <section class="traffic-history card" aria-labelledby="history-title">
    <div class="traffic-head">
      <div>
        <p class="eyebrow">Recorded traffic</p>
        <h3 id="history-title">Traffic history</h3>
        <p>
          Daily aggregates retained across service restarts. Missing observations remain unknown,
          and future days are excluded.
        </p>
      </div>
      <form class="history-controls" @submit.prevent="refresh">
        <label class="field"
          >Period<select v-model="period">
            <option value="month">Month</option>
            <option value="year">Year</option>
          </select></label
        >
        <label class="field"
          >Year (UTC)<input v-model.number="year" type="number" min="1970" max="2100" required
        /></label>
        <label v-if="period === 'month'" class="field"
          >Month<select v-model.number="month">
            <option v-for="value in 12" :key="value" :value="value">
              {{ String(value).padStart(2, '0') }}
            </option>
          </select></label
        >
        <button type="submit" class="button button-primary" :disabled="loading">
          {{ loading ? 'Loading…' : 'Show history' }}
        </button>
      </form>
    </div>
    <p v-if="error" class="notice notice-error" role="alert">{{ error }}</p>
    <div v-else-if="loading" class="history-loading">
      <p role="status" class="history-note">Fetching recorded traffic…</p>
      <span class="skeleton history-skeleton" aria-hidden="true"></span>
    </div>
    <template v-if="history && summary && network">
      <p class="history-note">
        <strong
          >{{ range }} ·
          {{
            summary.coverage === 'complete'
              ? 'Observed period'
              : summary.coverage === 'partial'
                ? 'Partial observations'
                : 'No observations'
          }}</strong
        ><br />{{ summary.observed_days }} observed days ({{ summary.complete_days }} complete,
        {{ summary.partial_days }} partial), {{ summary.missing_days }} missing,
        {{ summary.future_days }} future. These are traffic records, not an uptime percentage.
      </p>
      <p v-if="history.collector.state !== 'observed'" class="notice notice-warning" role="status">
        {{
          history.collector.state === 'stale'
            ? 'The collector is stale.'
            : 'The collector has not reported.'
        }}
        Retained history is still shown; recent traffic may be missing.
      </p>
      <p v-if="networkCollectorMessage" class="notice notice-warning" role="status">
        {{ networkCollectorMessage }}
        <span v-if="network.collector.reason"
          >Reason: {{ reasonText(network.collector.reason) }}.</span
        >
        Retained network peaks are still shown; unobserved intervals are not zero traffic.
      </p>
      <div class="metrics history-metrics">
        <article class="metric-card">
          <p class="small-label">Recorded requests</p>
          <p class="metric-value">{{ number(summary.requests) }}</p>
          <p class="metric-description">Dedicated download routes</p>
        </article>
        <article class="metric-card">
          <p class="small-label">Download bytes</p>
          <p class="metric-value">{{ bytes(summary.download_bytes) }}</p>
          <p class="metric-description">Successful GET payloads</p>
        </article>
        <article class="metric-card">
          <p class="small-label">HTTP 4xx / 5xx</p>
          <p class="metric-value">
            {{ number(summary.http_4xx) }} / {{ number(summary.http_5xx) }}
          </p>
          <p class="metric-description">Observed request errors</p>
        </article>
        <article class="metric-card" data-testid="network-peak">
          <p class="small-label">Peak sampled network egress</p>
          <p class="metric-value">{{ bitrate(network.summary.peak_egress_bytes_per_second) }}</p>
          <p class="metric-description">
            Interval average · approximately {{ network.interval_seconds }}s samples<br />
            All host protocols; not HTTPS-only
          </p>
        </article>
      </div>
      <DailyBarChart :days="history.days" :range="range" />
      <p class="history-note" data-testid="network-coverage">
        <strong>Network coverage: {{ network.summary.coverage }}</strong
        ><br />
        {{ number(network.summary.samples) }} valid intervals ·
        {{ number(network.summary.covered_seconds) }} seconds covered ·
        {{ network.summary.observed_days }} observed days,
        {{ network.summary.missing_days }} missing. The period peak is the maximum observed daily
        peak; it is not an instantaneous wire peak. Intervals longer than
        {{ network.max_interval_seconds }} seconds are excluded.<br />
        {{ network.notes.rate }} {{ network.notes.coverage }}<br />
        Last network sample: {{ formatTime(network.collector.last_sample_at) }} · Last network
        collection: {{ formatTime(network.collector.last_collected_at) }}
      </p>
      <p class="history-note">
        {{ history.notes.coverage }}<br />Last download-log collection:
        {{ formatTime(history.collector.last_collected_at) }} · Report generated:
        {{ formatTime(history.generated_at) }}
      </p>
      <details class="history-days disclosure">
        <summary>Daily records for {{ range }}</summary>
        <div
          class="table-wrap"
          tabindex="0"
          role="region"
          aria-label="Daily traffic records, scroll horizontally on small screens"
        >
          <table>
            <caption class="sr-only">
              Daily traffic observations in UTC
            </caption>
            <thead>
              <tr>
                <th scope="col">Date</th>
                <th scope="col">Coverage</th>
                <th scope="col">Requests</th>
                <th scope="col">Download bytes</th>
                <th scope="col">4xx / 5xx</th>
                <th scope="col">Network egress peak</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="day in history.days" :key="day.date">
                <th scope="row">{{ day.date }}</th>
                <td>
                  {{ day.state
                  }}<span v-if="day.state === 'partial'" class="cell-description"
                    >{{ day.observed_sources }}/{{ day.expected_sources }} sources observed<span
                      v-if="day.reasons.length"
                    >
                      ·
                      {{
                        day.reasons.map((reason) => reason.replaceAll('_', ' ')).join(', ')
                      }}</span
                    ></span
                  >
                </td>
                <td>{{ number(day.requests) }}</td>
                <td>{{ bytes(day.download_bytes) }}</td>
                <td>{{ number(day.http_4xx) }} / {{ number(day.http_5xx) }}</td>
                <td>
                  {{ bitrate(networkDays[day.date].peak_egress_bytes_per_second) }}
                  <span class="cell-description">
                    {{ networkDays[day.date].state }} ·
                    {{ number(networkDays[day.date].samples) }} valid intervals
                    <span v-if="networkDays[day.date].reasons.length">
                      · {{ networkDays[day.date].reasons.map(reasonText).join(', ') }}
                    </span>
                  </span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </details>
    </template>
  </section>
</template>
