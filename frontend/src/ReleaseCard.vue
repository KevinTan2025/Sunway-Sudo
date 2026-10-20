<script setup lang="ts">
import { computed } from 'vue'
import AppIcon from './AppIcon.vue'
import RelativeTime from './RelativeTime.vue'
import StateBadge from './StateBadge.vue'
import SyncTimeline from './SyncTimeline.vue'
import { formatBytes, formatTime, isFixture, publishedLinks, type Release } from './status'

const props = defineProps<{
  release: Release
  state: string
  stale: boolean
  reportAt?: string | null
}>()
const links = computed(() => publishedLinks(props.release))
const fixture = computed(() => isFixture(props.release))
const family = computed(() => props.release.distribution.toLowerCase())
const variantIcon = computed(() => {
  const variant = props.release.variant.toLowerCase()
  return variant.includes('server') ? 'server' : variant.includes('desktop') ? 'monitor' : 'disc'
})
</script>

<template>
  <article
    class="release-card card card-interactive"
    :class="`family-${family}`"
    :aria-labelledby="`release-${release.id}`"
  >
    <header class="release-head">
      <span class="variant-tile" :class="`distro-${family}`" aria-hidden="true"
        ><AppIcon :name="variantIcon"
      /></span>
      <div class="release-title">
        <h3 :id="`release-${release.id}`">{{ release.distribution }} {{ release.version }}</h3>
        <p class="release-meta">
          <span class="chip">{{ release.variant }}</span
          ><span class="chip chip-mono">{{ release.architecture }}</span>
        </p>
      </div>
      <StateBadge :value="state" />
    </header>
    <span v-if="fixture" class="fixture-badge">Test fixture · not an official image</span>
    <p v-if="release.warning" class="release-warning">
      <AppIcon name="warning" />{{ release.warning }}
    </p>
    <p v-if="release.support_notice" class="release-warning">
      <AppIcon name="info" />{{ release.support_notice }}
    </p>
    <dl class="release-facts">
      <div>
        <dt>Published</dt>
        <dd>
          <RelativeTime v-if="links" :value="release.published_at" /><span v-else
            >Not published</span
          >
        </dd>
      </div>
      <div>
        <dt>Size</dt>
        <dd class="tabular">{{ formatBytes(release.bytes) }}</dd>
      </div>
      <div v-if="release.queued_at">
        <dt>Queued</dt>
        <dd><RelativeTime :value="release.queued_at" /></dd>
      </div>
    </dl>
    <div class="release-actions">
      <template v-if="links">
        <a
          class="button button-primary download-link"
          :href="links.download"
          rel="noopener noreferrer"
          ><AppIcon name="download" />{{ fixture ? 'Download test fixture' : 'Download image' }}</a
        >
        <p class="release-verify">
          <AppIcon name="shield" /><a :href="links.checksum" rel="noopener noreferrer">Checksum</a
          ><span aria-hidden="true">·</span
          ><a :href="links.signature" rel="noopener noreferrer">Signature</a>
        </p>
      </template>
      <p v-else class="release-unpublished">No verified download reported</p>
    </div>
    <details class="disclosure release-schedule">
      <summary>Sync schedule</summary>
      <SyncTimeline
        kind="iso"
        :sync="release.sync"
        :last-published="release.published_at"
        :stale="stale"
        :report-at="reportAt"
      />
      <p class="sync-last-check">Last update check: {{ formatTime(release.last_check) }}</p>
    </details>
  </article>
</template>
