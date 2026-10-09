<script setup lang="ts">
import { computed } from 'vue'
import StateBadge from './StateBadge.vue'
import { formatTime, type SyncTiming } from './status'

const props = defineProps<{
  kind: 'apt' | 'iso'
  sync?: SyncTiming | null
  lastCheck?: string | null
  lastPublished?: string | null
  stale?: boolean
  reportAt?: string | null
}>()
const onDemand = computed(() => props.kind === 'apt')
const state = computed(() => (props.stale ? 'unknown' : props.sync?.state || 'unknown'))
const nextSync = computed(() => !onDemand.value && !props.stale && props.sync?.next_sync_at)
const eligibleNow = computed(
  () =>
    !!nextSync.value &&
    !!props.reportAt &&
    Date.parse(nextSync.value) <= Date.parse(props.reportAt),
)
const nextCheck = computed(() =>
  !props.stale && props.sync?.schedule_state === 'observed' ? props.sync.next_check_at : null,
)
const scheduleNote = computed(() => {
  if (props.stale) return 'Refresh to confirm the schedule'
  if (!props.sync) return 'Schedule not reported'
  if (props.sync.schedule_state === 'stale') return 'Schedule observation stale'
  if (props.sync.schedule_state === 'unavailable') return 'Schedule unavailable'
  if (props.sync.schedule_state === 'not_configured') return 'Schedule not configured'
  return 'Scheduled metadata check'
})
</script>

<template>
  <dl
    class="sync-timeline"
    :aria-label="onDemand ? 'Package cache activity' : 'ISO synchronization'"
  >
    <div>
      <dt>{{ onDemand ? 'Last metadata check' : 'Last sync' }}</dt>
      <dd>
        {{ formatTime(onDemand ? lastCheck : sync?.last_sync_at || lastPublished) }}
        <span v-if="!onDemand" class="sync-detail">Verified publication</span>
      </dd>
    </div>
    <div class="sync-activity">
      <dt>{{ onDemand ? 'Cache activity' : 'Sync activity' }}</dt>
      <dd>
        <span v-if="onDemand && state === 'idle'" class="on-demand-state">
          <span class="state-dot" aria-hidden="true"></span>On-demand cache
        </span>
        <StateBadge v-else :value="state" />
        <span v-if="stale" class="sync-detail">Current activity unconfirmed</span>
        <span v-else-if="sync?.started_at" class="sync-detail"
          >Since {{ formatTime(sync.started_at) }}</span
        >
        <span v-else-if="onDemand" class="sync-detail">Packages fetched when requested</span>
        <span v-else-if="state === 'idle'" class="sync-detail">Waiting for an upstream update</span>
      </dd>
    </div>
    <div>
      <dt>{{ onDemand ? 'Next metadata check' : nextSync ? 'Next sync' : 'Next update check' }}</dt>
      <dd>
        {{
          nextSync
            ? `${eligibleNow ? 'Eligible since ' : ''}${formatTime(nextSync)}`
            : nextCheck
              ? formatTime(nextCheck)
              : sync?.schedule_state === 'not_configured'
                ? 'Not scheduled'
                : 'Not reported'
        }}
        <span class="sync-detail">{{
          nextSync ? 'Eligible from · start depends on the queue' : scheduleNote
        }}</span>
      </dd>
    </div>
  </dl>
</template>
