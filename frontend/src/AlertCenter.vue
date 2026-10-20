<script setup lang="ts">
import { computed } from 'vue'
import AppIcon from './AppIcon.vue'
import RelativeTime from './RelativeTime.vue'
import { alertCodeLabel, alertStateLabel, type AlertFilter, type OperationalAlert } from './alerts'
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
const severityIcon = (alert: OperationalAlert) =>
  alert.severity === 'critical' ? 'octagon' : alert.severity === 'warning' ? 'warning' : 'info'
// The summary repeats the server's counts; an empty record is not a health claim.
const summary = computed(() => {
  const counts = report.value?.counts
  if (!counts || stale.value || error.value) return null
  if (counts.open)
    return {
      tone: 'warning',
      icon: 'warning' as const,
      title: `${counts.open} recorded ${counts.open === 1 ? 'condition needs' : 'conditions need'} attention`,
    }
  if (counts.acknowledged)
    return {
      tone: 'active',
      icon: 'clock' as const,
      title: `${counts.acknowledged} acknowledged ${counts.acknowledged === 1 ? 'condition is' : 'conditions are'} awaiting observed recovery`,
    }
  return {
    tone: 'good',
    icon: 'circleCheck' as const,
    title: 'No open or acknowledged alerts are recorded',
  }
})
</script>

<template>
  <section id="alerts" class="alert-center" aria-labelledby="alerts-title">
    <div class="alerts-head">
      <div>
        <p class="eyebrow">{{ canAcknowledge ? 'Operator access' : 'Service conditions' }}</p>
        <h1 id="alerts-title">Alert center</h1>
        <p>
          Review recorded conditions. Operator acknowledgement does not resolve a fault; recovery is
          recorded by the service checks.
        </p>
      </div>
      <button class="refresh-button" :disabled="loading || acknowledging !== null" @click="refresh">
        <AppIcon name="refresh" />{{ loading ? 'Refreshing alerts…' : 'Refresh alerts' }}
      </button>
    </div>
    <div v-if="summary" class="alert-summary" :class="`summary-${summary.tone}`">
      <span class="alert-summary-icon" aria-hidden="true"><AppIcon :name="summary.icon" /></span>
      <div>
        <strong>{{ summary.title }}</strong>
        <span
          >{{ report?.counts.resolved ?? 0 }} resolved in the record · Report generated
          <RelativeTime :value="report?.generated_at"
        /></span>
      </div>
    </div>
    <p v-if="!canAcknowledge" class="alert-internal-note">
      <AppIcon name="lock" />Read-only view. <a href="/operator/alerts/">Operator sign-in</a> is
      required to acknowledge alerts.
    </p>
    <div class="alert-center-toolbar">
      <div class="alert-filters segmented" role="group" aria-label="Filter alerts by lifecycle">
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
      <span class="alert-toolbar-note"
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
    <p v-if="actionMessage" class="alert-action-message" role="status">
      <AppIcon name="check" />{{ actionMessage }}
    </p>
    <div v-if="loading && !report" class="alert-loading">
      <p class="alert-empty" role="status">Loading alert records…</p>
      <div v-for="index in 3" :key="index" class="card skeleton-card" aria-hidden="true">
        <span class="skeleton skeleton-title"></span><span class="skeleton"></span
        ><span class="skeleton skeleton-short"></span>
      </div>
    </div>
    <p v-else-if="!report" class="alert-empty card">
      No alert report is available. This does not confirm that services are healthy.
    </p>
    <div v-else :class="{ 'stale-data': stale }" :aria-busy="loading" class="alert-records">
      <div v-if="!report.alerts.length" class="alert-empty card">
        <AppIcon name="circleCheck" />
        <p>
          {{
            shownFilter === 'all'
              ? 'No alerts have been recorded.'
              : `No ${alertStateLabel[shownFilter].toLowerCase()} alerts were returned.`
          }}
          An empty list does not confirm the health of checks that are not configured.
        </p>
      </div>
      <article
        v-for="alert in report.alerts"
        :key="alert.id"
        class="alert-record card"
        :class="[`alert-${alert.state}`, `severity-line-${alert.severity}`]"
        :aria-labelledby="`alert-${alert.id}-title`"
      >
        <span class="alert-icon" :class="`severity-${alert.severity}`" aria-hidden="true"
          ><AppIcon :name="severityIcon(alert)"
        /></span>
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
            class="acknowledge-button button button-primary button-small"
            :disabled="stale || loading || acknowledging !== null"
            @click="acknowledge(alert)"
          >
            {{ acknowledging === alert.id ? 'Saving…' : 'Acknowledge' }}</button
          ><span v-else-if="alert.state === 'acknowledged'" class="alert-awaiting"
            >Acknowledged<br />Waiting for observed recovery</span
          ><span v-else-if="alert.state === 'resolved'" class="alert-recovered"
            ><AppIcon name="circleCheck" />Recovery recorded</span
          ><span v-else class="alert-awaiting">Awaiting operator attention</span>
        </div>
        <dl class="alert-history">
          <div>
            <dt>First seen</dt>
            <dd>
              {{ formatTime(alert.first_seen) }}
              <span><RelativeTime :value="alert.first_seen" /></span>
            </dd>
          </div>
          <div>
            <dt>Last seen</dt>
            <dd>
              {{ formatTime(alert.last_seen) }}
              <span><RelativeTime :value="alert.last_seen" /></span>
            </dd>
          </div>
          <div v-if="alert.acknowledged_at" class="history-acknowledged">
            <dt>Acknowledged</dt>
            <dd>
              {{ formatTime(alert.acknowledged_at) }}
              <span><RelativeTime :value="alert.acknowledged_at" /></span>
            </dd>
          </div>
          <div v-if="alert.resolved_at" class="history-resolved">
            <dt>Resolved</dt>
            <dd>
              {{ formatTime(alert.resolved_at) }}
              <span><RelativeTime :value="alert.resolved_at" /></span>
            </dd>
          </div>
          <div class="history-count">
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
