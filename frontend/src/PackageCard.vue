<script setup lang="ts">
import { computed } from 'vue'
import AppIcon from './AppIcon.vue'
import RelativeTime from './RelativeTime.vue'
import StateBadge from './StateBadge.vue'
import SyncTimeline from './SyncTimeline.vue'
import { releaseSuite } from './packageGuide'
import { safeUrl, type PackageEntry } from './status'

const props = defineProps<{
  entry: PackageEntry
  stale: boolean
  reportAt?: string | null
  canSetUp: boolean
}>()
defineEmits<{ setup: [id: string] }>()
const suite = computed(() => releaseSuite(props.entry.id))
const repository = computed(() => safeUrl(props.entry.base_url))
const family = computed(() => props.entry.name.toLowerCase())
</script>

<template>
  <article
    class="package-card card card-interactive"
    :class="`family-${family}`"
    :aria-labelledby="`package-${entry.id}`"
  >
    <header class="package-head">
      <span class="distro-tile distro-small" :class="`distro-${family}`" aria-hidden="true">{{
        entry.name.charAt(0)
      }}</span>
      <div class="package-title">
        <h3 :id="`package-${entry.id}`">{{ entry.name }} {{ entry.version }}</h3>
        <span class="release-meta"
          ><span v-if="suite" class="chip chip-mono">{{ suite }}</span
          ><span class="chip chip-mono architecture">{{ entry.architecture }}</span></span
        >
      </div>
      <StateBadge :value="entry.health" />
    </header>
    <div
      v-if="entry.metadata_policy === 'retained_archive' || entry.security_support_ended_on"
      class="package-notes"
    >
      <p v-if="entry.metadata_policy === 'retained_archive'" class="package-note">
        <AppIcon name="layers" />Retained archive
      </p>
      <p v-if="entry.security_support_ended_on" class="package-note package-note-warning">
        <AppIcon name="warning" />Official security updates ended
        {{ entry.security_support_ended_on }}.
      </p>
    </div>
    <div class="package-foot">
      <p class="package-check">
        <AppIcon name="clock" /><span
          >Metadata checked <RelativeTime :value="entry.last_check"
        /></span>
      </p>
      <div class="package-actions">
        <button
          type="button"
          class="button button-secondary button-small"
          :disabled="!canSetUp"
          :aria-label="`Set up APT for ${entry.name} ${entry.version}`"
          @click="$emit('setup', entry.id)"
        >
          <AppIcon name="terminal" />Set up
        </button>
        <a v-if="repository" :href="repository" rel="noopener noreferrer" class="package-repo"
          >Repository path <AppIcon name="external"
        /></a>
        <span v-else class="muted">Not configured</span>
      </div>
    </div>
    <details class="disclosure package-details">
      <summary>Route details</summary>
      <p v-if="entry.description" class="package-description">{{ entry.description }}</p>
      <SyncTimeline
        kind="apt"
        :sync="entry.sync"
        :last-check="entry.last_check"
        :stale="stale"
        :report-at="reportAt"
      />
    </details>
  </article>
</template>
