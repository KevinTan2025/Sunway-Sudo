<script setup lang="ts">
import { computed } from 'vue'
import { alertCodeLabel, alertStateLabel, type AlertFilter } from './alerts'
import { formatTime } from './status'
import { useAlerts } from './useAlerts'

const props = withDefaults(defineProps<{ canAcknowledge?: boolean; operatorApi?: boolean }>(), {
  canAcknowledge: false,
  operatorApi: false,
})

const {
  report,
  filter,
  shownFilter,
  loading,
  error,
  actionError,
  actionMessage,
  acknowledging,
  stale,
  refresh,
  selectFilter,
  acknowledge,
} = useAlerts(props)
const filters: AlertFilter[] = ['all', 'open', 'acknowledged', 'resolved']
const total = computed(() =>
  report.value ? Object.values(report.value.counts).reduce((sum, value) => sum + value, 0) : null,
)
const count = (value: AlertFilter) =>
  value === 'all' ? total.value : (report.value?.counts[value] ?? null)
</script>

<template>
  <section id="alerts" class="data-section alert-center" aria-labelledby="alerts-title">
    <div class="section-heading">
      <div>
        <p class="eyebrow">{{ canAcknowledge ? 'Operator access' : 'Service conditions' }}</p>
        <h1 id="alerts-title">Alert center</h1>
        <p>
          Review recorded conditions. Operator acknowledgement does not resolve a fault; recovery is
          recorded by the service checks.
        </p>
      </div>
      <button class="refresh-button" :disabled="loading || acknowledging !== null" @click="refresh">
        <span aria-hidden="true">↻</span>{{ loading ? 'Refreshing alerts…' : 'Refresh alerts' }}
      </button>
    </div>
    <p v-if="!canAcknowledge" class="alert-internal-note">
      Read-only view. <a href="/operator/alerts/">Operator sign-in</a> is required to acknowledge
      alerts.
    </p>
    <div class="alert-center-toolbar">
      <div class="alert-filters" role="group" aria-label="Filter alerts by lifecycle">
        <button
          v-for="item in filters"
          :key="item"
          :aria-pressed="filter === item"
          :disabled="acknowledging !== null"
          @click="selectFilter(item)"
        >
          {{ alertStateLabel[item] }} <span class="alert-count">{{ count(item) ?? '—' }}</span>
        </button>
      </div>
      <span class="alert-internal-note"
        >Recorded conditions · External notifications are not enabled</span
      >
    </div>
    <div v-if="error" class="notice notice-error" role="alert">
      <strong>Unable to update the alert list.</strong>
      <p>
        {{ error }}
        <template v-if="report"
          >The previous “{{ alertStateLabel[shownFilter] }}” report remains visible and is
          stale.</template
        >
      </p>
      <button class="text-button" :disabled="loading" @click="refresh">Retry alerts</button>
    </div>
    <div v-else-if="stale" class="notice notice-warning" role="status">
      <strong>The alert report is stale.</strong>
      <p>
        Refresh before acknowledging an alert.
        <template v-if="shownFilter !== filter"
          >The previous “{{ alertStateLabel[shownFilter] }}” report is shown while the selected
          filter loads.</template
        >
      </p>
    </div>
    <div v-if="actionError" class="notice notice-error" role="alert">
      <strong>No acknowledgement has been confirmed.</strong>
      <p>{{ actionError }}</p>
      <button class="text-button" :disabled="loading" @click="refresh">Refresh alert state</button>
    </div>
    <p v-if="actionMessage" class="alert-action-message" role="status">{{ actionMessage }}</p>
    <p v-if="loading && !report" class="alert-empty" role="status">Loading alert records…</p>
    <p v-else-if="!report" class="alert-empty">
      No alert report is available. This does not confirm that services are healthy.
    </p>
    <div v-else :class="{ 'stale-data': stale }" :aria-busy="loading" class="alert-records">
      <p v-if="!report.alerts.length" class="alert-empty">
        {{
          shownFilter === 'all'
            ? 'No alerts have been recorded.'
            : `No ${alertStateLabel[shownFilter].toLowerCase()} alerts were returned.`
        }}
        An empty list does not confirm the health of checks that are not configured.
      </p>
      <article
        v-for="alert in report.alerts"
        :key="alert.id"
        class="alert-record"
        :class="`alert-${alert.state}`"
        :aria-labelledby="`alert-${alert.id}-title`"
      >
        <div class="alert-record-main">
          <div class="alert-record-tags">
            <span class="alert-severity" :class="`severity-${alert.severity}`">{{
              alert.severity
            }}</span
            ><span class="alert-lifecycle">{{ alertStateLabel[alert.state] }}</span
            ><span v-if="alert.provenance === 'fixture'" class="fixture-badge"
              >Test fixture · simulated condition</span
            ><span v-else-if="alert.provenance === 'unobserved'" class="alert-origin"
              >Source not observed</span
            ><span v-else class="alert-origin">Runtime observation</span>
          </div>
          <h2 :id="`alert-${alert.id}-title`">{{ alertCodeLabel(alert.code) }}</h2>
          <p class="alert-message">{{ alert.message }}</p>
          <p v-if="alert.release_id" class="alert-release">
            Release: <code>{{ alert.release_id }}</code>
          </p>
        </div>
        <div class="alert-record-action">
          <button
            v-if="alert.state === 'open' && canAcknowledge"
            class="acknowledge-button"
            :disabled="stale || loading || acknowledging !== null"
            @click="acknowledge(alert)"
          >
            {{ acknowledging === alert.id ? 'Saving…' : 'Acknowledge' }}</button
          ><span v-else-if="alert.state === 'acknowledged'" class="alert-awaiting"
            >Acknowledged<br />Waiting for observed recovery</span
          ><span v-else-if="alert.state === 'resolved'" class="alert-recovered"
            >Recovery recorded</span
          ><span v-else class="alert-awaiting">Awaiting operator attention</span>
        </div>
        <dl class="alert-history">
          <div>
            <dt>First seen</dt>
            <dd>{{ formatTime(alert.first_seen) }}</dd>
          </div>
          <div>
            <dt>Last seen</dt>
            <dd>{{ formatTime(alert.last_seen) }}</dd>
          </div>
          <div v-if="alert.acknowledged_at">
            <dt>Acknowledged</dt>
            <dd>{{ formatTime(alert.acknowledged_at) }}</dd>
          </div>
          <div v-if="alert.resolved_at">
            <dt>Resolved</dt>
            <dd>{{ formatTime(alert.resolved_at) }}</dd>
          </div>
          <div>
            <dt>Occurrences / reopened</dt>
            <dd>{{ alert.occurrences }} / {{ alert.reopened_count }}</dd>
          </div>
        </dl>
      </article>
      <div class="alert-report-footer">
        <span>{{ report.alerts.length }} records shown · {{ alertStateLabel[shownFilter] }}</span
        ><span>Report generated {{ formatTime(report.generated_at) }}</span>
      </div>
    </div>
  </section>
</template>

<style src="./alerts.css"></style>
