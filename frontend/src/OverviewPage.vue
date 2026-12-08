<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue'
import AppIcon from './AppIcon.vue'
import BenchmarkPanel from './BenchmarkPanel.vue'
import DistroLogo from './DistroLogo.vue'
import HeroIllustration from './HeroIllustration.vue'
import HowItWorks from './HowItWorks.vue'
import MetricsDashboard from './MetricsDashboard.vue'
import PackageCard from './PackageCard.vue'
import PackageGuide from './PackageGuide.vue'
import RelativeTime from './RelativeTime.vue'
import ReleaseCard from './ReleaseCard.vue'
import StateBadge from './StateBadge.vue'
import TrafficHistory from './TrafficHistory.vue'
import { packageGuide } from './packageGuide'
import {
  formatBytes,
  formatTime,
  publishedLinks,
  stateInfo,
  type MeasurementSource,
  type Release,
} from './status'
import { useStatus } from './useStatus'
import type { Environment } from './environment'

const props = defineProps<{ hostEnvironment: Environment | null }>()
const emit = defineEmits<{
  status: [value: { tone: string; label: string } | null]
  environment: [value: Environment | null]
}>()

const status = useStatus()
const data = status.data
const version = status.version
const loading = status.loading
const error = status.error
const versionError = status.versionError
const paused = status.paused
const observedAt = status.observedAt
const stale = status.stale
const refresh = () => status.refresh()

const packageSummaryState = computed(() =>
  stale.value || error.value ? 'unknown' : data.value?.summary.package_state,
)
const isoSummaryState = computed(() => {
  if (stale.value || error.value) return 'unknown'
  const state = data.value?.summary.iso_state
  if (state && ['syncing', 'verifying', 'publishing', 'checking'].includes(state.toLowerCase())) {
    const releases = data.value?.releases || []
    if (
      releases.some((release) => !!release.sync) &&
      !releases.some((release) => release.sync?.state === state.toLowerCase())
    )
      return 'unknown'
  }
  return state
})
const currentVersion = computed(() => version.value || data.value?.version)
const environment = computed(() => props.hostEnvironment ?? data.value?.environment ?? null)
watch(environment, (value) => emit('environment', value), { immediate: true })
const host = computed(() =>
  environment.value === 'production'
    ? 'sudo.kevin.moe'
    : environment.value === 'development'
      ? 'dev.sudo.kevin.moe'
      : window.location.host,
)

// The overall headline only summarises the two reported states; it never upgrades them.
const overall = computed(() => {
  if (!data.value)
    return error.value
      ? { tone: 'danger', label: 'Report unavailable', headline: 'Service report unavailable' }
      : { tone: 'neutral', label: 'Checking', headline: 'Waiting for the service report' }
  if (stale.value || error.value)
    return { tone: 'neutral', label: 'Status unknown', headline: 'Current status unknown' }
  const tones = [stateInfo(packageSummaryState.value).tone, stateInfo(isoSummaryState.value).tone]
  if (tones.includes('danger'))
    return { tone: 'danger', label: 'Disruption', headline: 'Service disruption reported' }
  if (tones.includes('warning'))
    return { tone: 'warning', label: 'Degraded', headline: 'Partly degraded' }
  if (tones.includes('active'))
    return { tone: 'active', label: 'Updating', headline: 'Updates in progress' }
  if (tones.every((tone) => tone === 'good'))
    return { tone: 'good', label: 'Operational', headline: 'All services operational' }
  const states = [packageSummaryState.value, isoSummaryState.value].map((state) =>
    (state || '').toLowerCase().replaceAll(' ', '_'),
  )
  if (states.includes('not_configured'))
    return { tone: 'neutral', label: 'Setup pending', headline: 'Some services are not configured' }
  return { tone: 'neutral', label: 'Partly unknown', headline: 'Some service states are unknown' }
})
watch(overall, (value) => emit('status', { tone: value.tone, label: value.label }), {
  immediate: true,
})

const observation = computed(() => data.value?.metrics)
const usableMeasurements = computed(
  () =>
    observation.value?.state === 'observed' &&
    !!observation.value.generated_at &&
    !!observation.value.window_start &&
    observation.value.window_seconds != null,
)
const measuredBytes = computed(() =>
  usableMeasurements.value && observation.value?.sources.nginx?.state === 'observed'
    ? observation.value.sources.nginx.download_bytes
    : null,
)
const ratio = computed(() => {
  const source = observation.value?.sources.acng
  if (
    !usableMeasurements.value ||
    source?.state !== 'observed' ||
    source.cache_hit_ratio_basis !== 'acng_log_request_efficiency_estimate' ||
    source.cache_hit_ratio == null
  )
    return 'Not measured'
  return `${(source.cache_hit_ratio * 100).toLocaleString('en', { maximumFractionDigits: 1 })}%`
})
function coverage(source: MeasurementSource | null | undefined): string {
  if (observation.value?.state === 'stale' || source?.state === 'stale')
    return 'Collection stale; current values are unavailable.'
  if (source?.state === 'no_samples')
    return 'No samples in the requested window; traffic is unknown.'
  if (!source || source.state === 'not_configured') return 'Collection not configured.'
  if (source.state !== 'observed')
    return 'Source unavailable or invalid; current values are unknown.'
  if (source.coverage === 'partial_log_window') return 'Partial log window; coverage is incomplete.'
  if (source.coverage === 'bounded_log_window')
    return 'Retained log records only; continuity is not verified.'
  return 'Log coverage is unknown.'
}
const versionMismatch = computed(
  () =>
    !!version.value &&
    !!data.value &&
    (version.value.version !== data.value.version.version ||
      version.value.commit !== data.value.version.commit),
)
const storageUsed = computed(() => {
  const total = data.value?.stats.storage_total_bytes
  const free = data.value?.stats.storage_free_bytes
  if (total == null || free == null || total <= 0 || free > total) return null
  return (total - free) / total
})
const metrics = computed(() => [
  {
    icon: 'download' as const,
    label: 'Download bytes',
    value: formatBytes(measuredBytes.value),
    description: 'Successful GET payloads in the observed log window',
  },
  {
    icon: 'layers' as const,
    label: 'ACNG request efficiency',
    value: ratio.value,
    description: 'Estimate from incoming and outgoing log records',
  },
  {
    icon: 'server' as const,
    label: 'Storage available',
    value: formatBytes(data.value?.stats.storage_free_bytes),
    description: 'Reported free storage',
  },
  {
    icon: 'box' as const,
    label: 'Storage capacity',
    value: formatBytes(data.value?.stats.storage_total_bytes),
    description: 'Reported storage allocation',
  },
])
function releaseState(release: Release): string {
  if (stale.value || error.value) return 'unknown'
  if (
    release.sync &&
    ['SYNCING', 'VERIFYING', 'PUBLISHING', 'CHECKING'].includes(release.state.toUpperCase())
  )
    return release.sync.state
  return release.state
}
const releaseGroups = computed(() => {
  const groups = new Map<string, Release[]>()
  for (const release of data.value?.releases ?? []) {
    const group = groups.get(release.distribution) ?? []
    group.push(release)
    groups.set(release.distribution, group)
  }
  return [...groups.entries()].map(([name, releases]) => ({ name, releases }))
})
const published = computed(() =>
  (data.value?.releases ?? []).filter((release) => publishedLinks(release)),
)
const publishedBytes = computed(() =>
  published.value.every((release) => release.bytes != null)
    ? published.value.reduce((sum, release) => sum + (release.bytes ?? 0), 0)
    : null,
)
const guideEnvironment = computed(() => data.value?.environment ?? 'development')
const guideStale = computed(() => stale.value || !!error.value || !data.value)
const selectedRelease = ref('')
async function setUp(id: string) {
  selectedRelease.value = id
  await nextTick()
  document.getElementById('setup')?.scrollIntoView?.({ block: 'start' })
  document.getElementById('apt-release')?.focus({ preventScroll: true })
}
</script>

<template>
  <div class="overview">
    <section class="hero" aria-labelledby="page-title">
      <div class="hero-inner page">
        <div class="hero-copy">
          <p class="sticker">Open-source mirror · Malaysia</p>
          <h1 id="page-title">SUDO<br /><em>Mirror</em></h1>
          <p class="hero-lede">Ubuntu &amp; Debian, delivered locally and verified end to end.</p>
          <p class="hero-description">
            Packages are cached when someone first asks for them. Installation images are published
            only after their signed checksums match. Every state on this page is reported as it was
            observed.
          </p>
          <div class="hero-actions">
            <a class="button button-primary" href="#setup"><AppIcon name="terminal" />Set up APT</a
            ><a class="button button-secondary" href="#releases"
              >Download an ISO <AppIcon name="arrow"
            /></a>
          </div>
          <a class="status-ticket" href="#status" :class="`ticket-${overall.tone}`"
            ><span class="ticket-dot" aria-hidden="true"></span
            ><span
              ><b>{{ overall.label }}</b> · {{ overall.headline
              }}<template v-if="observedAt">
                · checked <RelativeTime :value="observedAt" /></template></span
            ><AppIcon name="arrow"
          /></a>
          <p class="development-note">
            {{
              environment === 'production'
                ? 'Public package downloads and verified ISO images.'
                : environment === 'development'
                  ? 'You are viewing the development environment.'
                  : 'Waiting to verify this service environment.'
            }}
            Service availability and measurements are reported by the API.
          </p>
        </div>
        <figure class="hero-art">
          <HeroIllustration />
          <figcaption class="scene-label">Node 01<br />Cyberjaya · MY</figcaption>
        </figure>
      </div>
    </section>

    <div class="stats-strip">
      <dl class="stats-inner page">
        <div class="stat stat-teal">
          <dd class="tabular">
            <span v-if="data">{{ data.packages.length }}</span
            ><span v-else class="skeleton stat-skeleton" aria-hidden="true"></span>
          </dd>
          <dt>APT releases</dt>
        </div>
        <div class="stat stat-pink">
          <dd class="tabular">
            <span v-if="data">{{ published.length }}</span
            ><span v-else class="skeleton stat-skeleton" aria-hidden="true"></span>
          </dd>
          <dt>Verified ISOs</dt>
        </div>
        <div class="stat stat-amber">
          <dd class="tabular">
            <span v-if="data">{{ formatBytes(publishedBytes) }}</span
            ><span v-else class="skeleton stat-skeleton" aria-hidden="true"></span>
          </dd>
          <dt>Published</dt>
        </div>
        <div class="stat stat-violet">
          <dd class="tabular">
            <span v-if="currentVersion">{{ currentVersion.version }}</span
            ><span v-else class="skeleton stat-skeleton" aria-hidden="true"></span>
          </dd>
          <dt>Deployed</dt>
        </div>
      </dl>
    </div>
    <div class="ticker" aria-hidden="true">
      <div class="ticker-track">
        <!-- Two identical groups: moving by exactly one group keeps the loop seamless. -->
        <span v-for="group in 2" :key="group" class="ticker-group"
          ><span v-for="phrase in 4" :key="phrase"
            >Ubuntu ✦ Debian ✦ On-demand APT cache ✦ Signed ISO images ✦ HTTPS ✦ Observed, not
            assumed ✦&nbsp;</span
          ></span
        >
      </div>
    </div>

    <div class="page">
      <div v-if="error" class="notice notice-error" role="alert">
        <strong>{{
          data
            ? 'Update failed. The previous report is still shown.'
            : 'The service report is unavailable.'
        }}</strong>
        <p>
          {{ error }}
          {{
            data
              ? 'Treat the displayed states and measurements as stale.'
              : 'No service health or statistics can be confirmed.'
          }}
        </p>
        <button class="text-button" :disabled="loading" @click="refresh">Try again</button>
      </div>
      <div v-else-if="stale" class="notice notice-warning" role="status">
        <strong>This report is stale.</strong>
        <p>
          The API’s report is more than 90 seconds old. Its states may no longer reflect current
          service conditions.
        </p>
      </div>
      <div v-if="versionError || versionMismatch" class="notice notice-warning" role="status">
        <strong>{{
          versionMismatch
            ? 'Version reports do not agree.'
            : 'The separate version check is unavailable.'
        }}</strong>
        <p>
          {{
            versionMismatch
              ? 'The status snapshot and version endpoint report different builds. A deployment may be in progress; refresh before relying on this snapshot.'
              : 'The version above comes from the last successful status response.'
          }}
        </p>
      </div>

      <section id="status" class="section status-section" aria-labelledby="status-title">
        <div class="section-heading">
          <div>
            <p class="eyebrow">01 / Live status</p>
            <h2 id="status-title">Service report</h2>
            <p>
              Read from the status API every 30 seconds. A report older than 90 seconds is treated
              as stale, and nothing is shown as healthy without a fresh reading.
            </p>
          </div>
        </div>
        <div class="overview-card card" :class="`overall-${overall.tone}`">
          <div class="overview-top">
            <span class="small-label">Current service report</span
            ><span class="live-label">{{
              stale ? 'Report stale' : data ? 'Report received' : 'Awaiting API'
            }}</span>
          </div>
          <div class="status-grid">
            <div class="overall" role="status" aria-live="polite">
              <span class="overall-indicator" aria-hidden="true"></span>
              <div>
                <strong>{{ overall.headline }}</strong>
                <span v-if="observedAt">Last received <RelativeTime :value="observedAt" /></span
                ><span v-else>{{ loading ? 'Contacting the status API…' : 'No report yet' }}</span>
              </div>
            </div>
            <div class="service-row">
              <span class="service-icon" aria-hidden="true"><AppIcon name="box" /></span>
              <div>
                <strong>Package cache</strong><span>Requested packages, cached on demand</span>
              </div>
              <StateBadge :value="packageSummaryState" />
            </div>
            <div class="service-row">
              <span class="service-icon" aria-hidden="true"><AppIcon name="disc" /></span>
              <div>
                <strong>ISO publications</strong
                ><span>Selected images, verified before publication</span>
              </div>
              <StateBadge :value="isoSummaryState" />
            </div>
          </div>
          <div class="status-foot">
            <dl class="build-details">
              <div>
                <dt>Deployed version</dt>
                <dd>{{ currentVersion?.version || 'Not recorded' }}</dd>
              </div>
              <div>
                <dt>Commit</dt>
                <dd>
                  <code :title="currentVersion?.commit">{{
                    currentVersion?.commit === 'unknown'
                      ? 'Not recorded'
                      : currentVersion?.commit?.slice(0, 12) || 'Not recorded'
                  }}</code>
                </dd>
              </div>
              <div>
                <dt>Last received</dt>
                <dd class="timestamp">{{ formatTime(observedAt) }}</dd>
              </div>
            </dl>
            <div class="update-bar">
              <span
                ><span
                  class="update-indicator"
                  :class="{ 'is-stale': stale || error }"
                  aria-hidden="true"
                ></span
                >{{
                  paused ? 'Updates paused while this tab is hidden' : 'Refreshes every 30 seconds'
                }}</span
              ><button class="refresh-button" :disabled="loading" @click="refresh">
                <AppIcon name="refresh" />{{ loading ? 'Refreshing…' : 'Refresh now' }}
              </button>
            </div>
          </div>
        </div>
      </section>

      <HowItWorks :host="host" />

      <section id="releases" class="section" aria-labelledby="releases-title">
        <div class="section-heading">
          <div>
            <p class="eyebrow">03 / Verified publications</p>
            <h2 id="releases-title">ISO images</h2>
            <p>
              Latest selected releases. A previous verified publication may remain available while
              an update is pending.
            </p>
          </div>
          <span class="section-count">{{
            data ? `${data.releases.length} image entries` : 'Awaiting report'
          }}</span>
        </div>
        <div v-if="!data" class="card-grid" :aria-busy="loading">
          <div v-for="index in 3" :key="index" class="card skeleton-card" aria-hidden="true">
            <span class="skeleton skeleton-title"></span><span class="skeleton"></span
            ><span class="skeleton skeleton-short"></span>
          </div>
          <p class="sr-only">ISO entries will appear when the API responds.</p>
        </div>
        <p v-else-if="!data.releases.length" class="empty-state card">
          No ISO entries have been reported.
        </p>
        <div v-else :class="{ 'stale-data': stale }">
          <div v-for="group in releaseGroups" :key="group.name" class="release-group">
            <h3 class="group-title">
              <DistroLogo :name="group.name" size="small" />{{ group.name
              }}<span class="group-count">{{ group.releases.length }}</span>
            </h3>
            <div class="card-grid">
              <ReleaseCard
                v-for="release in group.releases"
                :key="release.id"
                :release="release"
                :state="releaseState(release)"
                :stale="stale || !!error"
                :report-at="data.generated_at"
              />
            </div>
          </div>
        </div>
        <div class="legend">
          <span class="small-label">Reading the states</span
          ><span><b>Not configured</b> — service setup is pending</span
          ><span><b>Delayed</b> — detected update remains unpublished</span
          ><span><b>Failed</b> — latest attempt needs attention</span>
        </div>
      </section>

      <section id="packages" class="section" aria-labelledby="packages-title">
        <div class="section-heading">
          <div>
            <p class="eyebrow">04 / On-demand delivery</p>
            <h2 id="packages-title">APT package cache</h2>
            <p>
              Supported routes and their health. A working cache does not mean a complete archive is
              stored locally.
            </p>
          </div>
          <span class="section-count">{{
            data ? `${data.packages.length} package entries` : 'Awaiting report'
          }}</span>
        </div>
        <div class="packages-layout">
          <div>
            <div v-if="!data" class="package-grid" :aria-busy="loading">
              <div v-for="index in 4" :key="index" class="card skeleton-card" aria-hidden="true">
                <span class="skeleton skeleton-title"></span
                ><span class="skeleton skeleton-short"></span>
              </div>
              <p class="sr-only">Package entries will appear when the API responds.</p>
            </div>
            <p v-else-if="!data.packages.length" class="empty-state card">
              No package entries have been reported.
            </p>
            <div v-else class="package-grid" :class="{ 'stale-data': stale }">
              <PackageCard
                v-for="entry in data.packages"
                :key="entry.id"
                :entry="entry"
                :stale="stale || !!error"
                :report-at="data.generated_at"
                :can-set-up="!!packageGuide(entry, guideStale, guideEnvironment)"
                @setup="setUp"
              />
            </div>
          </div>
          <PackageGuide
            v-model:selected="selectedRelease"
            :packages="data?.packages || []"
            :stale="guideStale"
            :environment="guideEnvironment"
          />
        </div>
      </section>

      <section id="history" class="section" aria-labelledby="history-section-title">
        <div class="section-heading">
          <div>
            <p class="eyebrow">05 / Measured, not assumed</p>
            <h2 id="history-section-title">Service metrics</h2>
            <p>
              Figures come from the service’s own logs and counters. Unreported measurements remain
              “Not measured”; they are not counted as zero. All times are UTC.
            </p>
          </div>
        </div>
        <div class="metrics" aria-label="Measured statistics" :class="{ 'stale-data': stale }">
          <article
            v-for="metric in metrics"
            :key="metric.label"
            class="metric-card card"
            :class="{ 'is-unmeasured': metric.value === 'Not measured' }"
          >
            <p class="metric-label">
              <AppIcon :name="metric.icon" /><span class="small-label">{{ metric.label }}</span>
            </p>
            <p class="metric-value tabular">
              <AppIcon v-if="metric.value === 'Not measured'" name="info" />{{ metric.value }}
            </p>
            <p class="metric-description">{{ metric.description }}</p>
            <span
              v-if="metric.label === 'Storage available' && storageUsed !== null"
              class="usage-bar"
              role="img"
              :aria-label="`${Math.round(storageUsed * 100)}% of reported storage in use`"
              ><span :style="{ width: `${Math.max(2, storageUsed * 100)}%` }"></span
            ></span>
          </article>
        </div>
        <details class="measurement-context disclosure">
          <summary>Measurement sources &amp; coverage</summary>
          <p v-if="observation?.generated_at && observation?.window_start">
            <strong>Requested log window:</strong> {{ formatTime(observation.window_start) }} –
            {{ formatTime(observation.generated_at) }}.
            <span>The retained records may cover only part of this window.</span>
          </p>
          <p v-else>
            Log collection times and coverage have not been reported. Download and cache estimates
            cannot yet be confirmed.
          </p>
          <div class="measurement-sources">
            <p>
              <strong>Nginx downloads</strong><span>{{ coverage(observation?.sources.nginx) }}</span
              ><span
                >Last logged event:
                {{ formatTime(observation?.sources.nginx?.last_event_at) }}</span
              >
            </p>
            <p>
              <strong>APT-Cacher NG</strong><span>{{ coverage(observation?.sources.acng) }}</span
              ><span
                >Last logged event: {{ formatTime(observation?.sources.acng?.last_event_at) }}</span
              >
            </p>
          </div>
          <p>
            Download bytes count successful GET responses (200 or 206) from dedicated APT and ISO
            download logs. HEAD requests, errors, page visits and local health probes are excluded.
          </p>
          <p>
            ACNG request efficiency is its log-based estimate: the difference between outgoing and
            incoming record counts, divided by the larger count. It is not a measured hit rate for
            individual requests, or a byte reuse ratio. ACNG records include local metadata probes
            and maintenance as well as client transfers.
          </p>
          <p>
            Log rotation gaps cannot be inferred from these aggregates. These figures are not
            lifetime totals or a complete-window traffic guarantee.
          </p>
        </details>
        <MetricsDashboard />
        <BenchmarkPanel />
        <TrafficHistory />
      </section>

      <section id="guidance" class="section" aria-labelledby="guidance-title">
        <div class="section-heading">
          <div>
            <p class="eyebrow">06 / Use with confidence</p>
            <h2 id="guidance-title">Before you switch</h2>
            <p>
              Keep the upstream verification chain intact, from repository metadata to downloaded
              files.
            </p>
          </div>
        </div>
        <div class="guidance-grid">
          <article class="guidance-card card">
            <span class="guide-icon" aria-hidden="true"><AppIcon name="terminal" /></span>
            <h3>Configure APT deliberately</h3>
            <p>
              Use a reviewed package URL for your exact distribution, release and architecture.
              Replace only the repository base URL in your APT sources; retain suites, components
              and the distribution’s signing key configuration.
            </p>
            <p>
              No generic proxy setting is required. Do not switch a working client to an entry
              marked <strong>Not configured</strong>.
            </p>
            <div class="code-example">
              <span>After configuring an available route</span><code>sudo apt update</code>
            </div>
            <p class="small-copy">
              Keep a copy of your original sources so you can return to an official upstream. Never
              disable signature verification.
            </p>
          </article>
          <article class="guidance-card card">
            <span class="guide-icon" aria-hidden="true"><AppIcon name="shield" /></span>
            <h3>Verify every ISO</h3>
            <p>
              Download the image together with its checksum manifest and signature. Authenticate the
              manifest using the distribution’s trusted release key, then compare the image checksum
              against that authenticated manifest.
            </p>
            <p>
              Check the published timestamp and any warnings. A <strong>Test fixture</strong> is
              development data and must not be used as an installation image.
            </p>
            <div class="verification-links">
              <a href="https://ubuntu.com/tutorials/how-to-verify-ubuntu" rel="noopener noreferrer"
                >Ubuntu verification guide <AppIcon name="external" /></a
              ><a href="https://www.debian.org/CD/verify" rel="noopener noreferrer"
                >Debian verification guide <AppIcon name="external"
              /></a>
            </div>
            <p class="small-copy">
              Integrity verification detects corruption or substitution. It does not establish that
              trusted upstream software is free from malicious code.
            </p>
          </article>
        </div>
        <p class="privacy-note">
          <AppIcon name="lock" /><span
            >Traffic statistics use aggregate request counts and byte totals. Download access logs
            omit client IP addresses and requested paths. Request error logs are discarded because
            they can include client identifiers. Anonymous HTTP status counts and service startup
            diagnostics remain available.</span
          >
        </p>
      </section>
    </div>
  </div>
</template>
