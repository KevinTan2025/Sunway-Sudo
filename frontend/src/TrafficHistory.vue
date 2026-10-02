<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { parseHistory, type HistoryDocument } from './history'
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
  <section id="history" class="data-section traffic-history" aria-labelledby="history-title">
    <div class="section-heading">
      <div>
        <p class="eyebrow">Recorded traffic</p>
        <h2 id="history-title">Traffic history</h2>
        <p>
          Daily aggregates retained across service restarts. Missing observations remain unknown,
          and future days are excluded.
        </p>
      </div>
    </div>
    <form class="history-controls" @submit.prevent="refresh">
      <label
        >Period<select v-model="period">
          <option value="month">Month</option>
          <option value="year">Year</option>
        </select></label
      >
      <label
        >Year (UTC)<input v-model.number="year" type="number" min="1970" max="2100" required
      /></label>
      <label v-if="period === 'month'"
        >Month<select v-model.number="month">
          <option v-for="value in 12" :key="value" :value="value">
            {{ String(value).padStart(2, '0') }}
          </option>
        </select></label
      >
      <button type="submit" :disabled="loading">{{ loading ? 'Loading…' : 'Show history' }}</button>
    </form>
    <p v-if="error" class="notice notice-error" role="alert">{{ error }}</p>
    <p v-else-if="loading" role="status" class="history-note">Fetching recorded traffic…</p>
    <template v-if="history && summary">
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
        <article class="metric-card">
          <p class="small-label">Completion-second peak</p>
          <p class="metric-value">
            {{
              summary.peak_complete && summary.peak_completed_bytes_per_second != null
                ? `${bytes(summary.peak_completed_bytes_per_second)}/s`
                : 'Not observed'
            }}
          </p>
          <p class="metric-description">Log estimate, not network throughput</p>
        </article>
      </div>
      <p class="history-note">
        {{ history.notes.coverage }} {{ history.notes.peak }}<br />Last collection:
        {{ formatTime(history.collector.last_collected_at) }} · Report generated:
        {{ formatTime(history.generated_at) }}
      </p>
      <details class="history-days">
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
              </tr>
            </tbody>
          </table>
        </div>
      </details>
    </template>
  </section>
</template>
