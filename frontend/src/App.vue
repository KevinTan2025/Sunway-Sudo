<script setup lang="ts">
import { computed } from 'vue'
import StateBadge from './StateBadge.vue'
import AlertCenter from './AlertCenter.vue'
import PackageGuide from './PackageGuide.vue'
import TrafficHistory from './TrafficHistory.vue'
import FileBrowser from './FileBrowser.vue'
import SyncTimeline from './SyncTimeline.vue'
import { directoryPath } from './browse'
import {
  formatBytes,
  formatTime,
  isFixture,
  publishedLinks,
  safeUrl,
  type MeasurementSource,
  type Release,
} from './status'
import { useStatus } from './useStatus'
import { environmentForOrigin, operatorAccess } from './environment'

const browsePath = directoryPath(window.location.pathname)
const alertsPage = ['/alerts', '/alerts/', '/operator/alerts', '/operator/alerts/'].includes(
  window.location.pathname,
)
const operator = operatorAccess(window.location.origin, window.location.pathname)
const hostEnvironment = environmentForOrigin(window.location.origin)
const status = browsePath === null && !alertsPage ? useStatus() : null
const data = computed(() => status?.data.value ?? null)
const version = computed(() => status?.version.value ?? null)
const loading = computed(() => status?.loading.value ?? false)
const error = computed(() => status?.error.value ?? '')
const versionError = computed(() => status?.versionError.value ?? false)
const paused = computed(() => status?.paused.value ?? false)
const observedAt = computed(() => status?.observedAt.value ?? null)
const stale = computed(() => status?.stale.value ?? false)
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
const refresh = () => status?.refresh()
const currentVersion = computed(() => version.value || data.value?.version)
const environment = computed(() => hostEnvironment ?? data.value?.environment ?? null)
const environmentLabel = computed(() =>
  environment.value === 'production'
    ? 'Production'
    : environment.value === 'development'
      ? 'Development'
      : 'Environment unverified',
)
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
const metrics = computed(() => [
  {
    label: 'Download bytes',
    value: formatBytes(measuredBytes.value),
    description: 'Successful GET payloads in the observed log window',
  },
  {
    label: 'ACNG request efficiency',
    value: ratio.value,
    description: 'Estimate from incoming and outgoing log records',
  },
  {
    label: 'Storage available',
    value: formatBytes(data.value?.stats.storage_free_bytes),
    description: 'Reported free storage',
  },
  {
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
</script>

<template>
  <a class="skip-link" href="#main">Skip to content</a>
  <header class="site-header">
    <div class="header-inner">
      <a class="brand" href="/" aria-label="SUDO home"
        ><span class="brand-mark" aria-hidden="true">S/</span
        ><span>SUDO<span class="brand-subtitle">Open source distribution</span></span></a
      >
      <nav aria-label="Main navigation">
        <a href="/#packages">Packages</a><a href="/#releases">ISO images</a
        ><a href="/files/">Browse files</a
        ><a href="/alerts/" :aria-current="alertsPage ? 'page' : undefined">Alerts</a
        ><a href="/#history">History</a><a href="/#guidance">Get started</a>
      </nav>
      <span class="environment-badge"><span aria-hidden="true"></span>{{ environmentLabel }}</span>
    </div>
  </header>

  <main v-if="browsePath !== null" id="main" tabindex="-1">
    <FileBrowser :path="browsePath" />
  </main>
  <main v-else-if="alertsPage" id="main" class="alerts-page" tabindex="-1">
    <a class="back-link" href="/">← Service overview</a>
    <AlertCenter :can-acknowledge="operator.canAcknowledge" :operator-api="operator.operatorApi" />
  </main>
  <main v-else id="main" tabindex="-1">
    <section class="hero" aria-labelledby="page-title">
      <div class="hero-text">
        <p class="eyebrow">Service overview</p>
        <h1 id="page-title">A clear view of<br /><em>what’s available.</em></h1>
        <p class="hero-description">
          Package delivery and verified ISO publications, with their operating states kept in view.
        </p>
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
      <div class="overview-card">
        <div class="overview-top">
          <span class="small-label">Current service report</span
          ><span class="live-label">{{
            stale ? 'Report stale' : data ? 'Report received' : 'Awaiting API'
          }}</span>
        </div>
        <div class="service-row">
          <div><strong>Package cache</strong><span>Requested packages, cached on demand</span></div>
          <StateBadge :value="packageSummaryState" />
        </div>
        <div class="service-row">
          <div>
            <strong>ISO publications</strong
            ><span>Selected images, verified before publication</span>
          </div>
          <StateBadge :value="isoSummaryState" />
        </div>
        <div class="build-detail">
          <span>Deployed version</span
          ><strong>{{ currentVersion?.version || 'Not recorded' }}</strong>
        </div>
        <div class="build-detail">
          <span>Commit</span
          ><code :title="currentVersion?.commit">{{
            currentVersion?.commit === 'unknown'
              ? 'Not recorded'
              : currentVersion?.commit?.slice(0, 12) || 'Not recorded'
          }}</code>
        </div>
      </div>
    </section>

    <div class="update-bar">
      <div>
        <span
          class="update-indicator"
          :class="{ 'is-stale': stale || error }"
          aria-hidden="true"
        ></span
        ><span>{{
          paused ? 'Updates paused while this tab is hidden' : 'Refreshes every 30 seconds'
        }}</span
        ><span class="timestamp">Last received: {{ formatTime(observedAt) }}</span>
      </div>
      <button class="refresh-button" :disabled="loading" @click="refresh">
        <span aria-hidden="true">↻</span>{{ loading ? 'Refreshing…' : 'Refresh now' }}
      </button>
    </div>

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
    <div v-if="!data && loading" class="notice" role="status">Fetching the service report…</div>

    <section class="metrics" aria-label="Measured statistics" :class="{ 'stale-data': stale }">
      <article v-for="metric in metrics" :key="metric.label" class="metric-card">
        <p class="small-label">{{ metric.label }}</p>
        <p class="metric-value">{{ metric.value }}</p>
        <p class="metric-description">{{ metric.description }}</p>
      </article>
    </section>
    <p class="measurement-note">
      Unreported measurements remain “Not measured”; they are not counted as zero. All times are
      UTC.
    </p>
    <section class="measurement-context" aria-label="Measurement sources and coverage">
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
            >Last logged event: {{ formatTime(observation?.sources.nginx?.last_event_at) }}</span
          >
        </p>
        <p>
          <strong>APT-Cacher NG</strong><span>{{ coverage(observation?.sources.acng) }}</span
          ><span
            >Last logged event: {{ formatTime(observation?.sources.acng?.last_event_at) }}</span
          >
        </p>
      </div>
      <details>
        <summary>How these measurements are calculated</summary>
        <p>
          Download bytes count successful GET responses (200 or 206) from dedicated APT and ISO
          download logs. HEAD requests, errors, page visits and local health probes are excluded.
        </p>
        <p>
          ACNG request efficiency is its log-based estimate: the difference between outgoing and
          incoming record counts, divided by the larger count. It is not a measured hit rate for
          individual requests, or a byte reuse ratio. ACNG records include local metadata probes and
          maintenance as well as client transfers.
        </p>
        <p>
          Log rotation gaps cannot be inferred from these aggregates. These figures are not lifetime
          totals or a complete-window traffic guarantee.
        </p>
      </details>
    </section>

    <TrafficHistory />

    <section id="packages" class="data-section" aria-labelledby="packages-title">
      <div class="section-heading">
        <div>
          <p class="eyebrow">01 / On-demand delivery</p>
          <h2 id="packages-title">Package cache</h2>
          <p>
            Supported routes and their health. A working cache does not mean a complete archive is
            stored locally.
          </p>
        </div>
        <span class="section-count">{{
          data ? `${data.packages.length} package entries` : 'Awaiting report'
        }}</span>
      </div>
      <div
        class="table-wrap"
        tabindex="0"
        role="region"
        aria-label="Package cache entries, scroll horizontally on small screens"
        :class="{ 'stale-data': stale }"
      >
        <table>
          <caption class="sr-only">
            Package cache health and last checks
          </caption>
          <thead>
            <tr>
              <th scope="col">Distribution</th>
              <th scope="col">Architecture</th>
              <th scope="col">Service state</th>
              <th scope="col">Cache activity &amp; schedule</th>
              <th scope="col">Repository</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="pkg in data?.packages || []" :key="pkg.id">
              <th scope="row">
                <strong>{{ pkg.name }} {{ pkg.version }}</strong
                ><span v-if="pkg.description" class="cell-description">{{ pkg.description }}</span>
              </th>
              <td>
                <span class="architecture">{{ pkg.architecture }}</span>
              </td>
              <td>
                <StateBadge :value="pkg.health" />
                <span v-if="pkg.metadata_policy === 'retained_archive'" class="cell-description">
                  Retained archive
                </span>
                <span v-if="pkg.security_support_ended_on" class="cell-description">
                  Official security updates ended {{ pkg.security_support_ended_on }}.
                </span>
              </td>
              <td>
                <SyncTimeline
                  kind="apt"
                  :sync="pkg.sync"
                  :last-check="pkg.last_check"
                  :stale="stale || !!error"
                  :report-at="data?.generated_at"
                />
              </td>
              <td>
                <a
                  v-if="safeUrl(pkg.base_url)"
                  :href="safeUrl(pkg.base_url)!"
                  rel="noopener noreferrer"
                  >Repository path <span aria-hidden="true">↗</span></a
                ><span v-else class="muted">Not configured</span>
              </td>
            </tr>
            <tr v-if="!data?.packages.length">
              <td colspan="5" class="empty-cell">
                {{
                  data
                    ? 'No package entries have been reported.'
                    : 'Package entries will appear when the API responds.'
                }}
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <section id="releases" class="data-section" aria-labelledby="releases-title">
      <div class="section-heading">
        <div>
          <p class="eyebrow">02 / Verified publications</p>
          <h2 id="releases-title">ISO images</h2>
          <p>
            Latest selected releases. A previous verified publication may remain available while an
            update is pending.
          </p>
        </div>
        <span class="section-count">{{
          data ? `${data.releases.length} image entries` : 'Awaiting report'
        }}</span>
      </div>
      <div
        class="table-wrap"
        tabindex="0"
        role="region"
        aria-label="ISO publications, scroll horizontally on small screens"
        :class="{ 'stale-data': stale }"
      >
        <table class="iso-table">
          <caption class="sr-only">
            ISO update states, verification metadata and published download links
          </caption>
          <thead>
            <tr>
              <th scope="col">Image</th>
              <th scope="col">Update state</th>
              <th scope="col">Sync activity &amp; schedule</th>
              <th scope="col">Verified publication</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="release in data?.releases || []" :key="release.id">
              <th scope="row">
                <strong>{{ release.distribution }} {{ release.version }}</strong
                ><span class="cell-description"
                  >{{ release.variant }} <span aria-hidden="true">·</span>
                  {{ release.architecture }}</span
                ><span v-if="isFixture(release)" class="fixture-badge"
                  >Test fixture · not an official image</span
                ><span v-if="release.warning" class="release-warning">{{ release.warning }}</span
                ><span v-if="release.support_notice" class="release-warning">{{
                  release.support_notice
                }}</span>
              </th>
              <td>
                <StateBadge :value="releaseState(release)" /><span
                  v-if="release.queued_at"
                  class="cell-description"
                  >Queued {{ formatTime(release.queued_at) }}</span
                >
              </td>
              <td>
                <SyncTimeline
                  kind="iso"
                  :sync="release.sync"
                  :last-published="release.published_at"
                  :stale="stale || !!error"
                  :report-at="data?.generated_at"
                />
                <p class="sync-last-check">
                  Last update check: {{ formatTime(release.last_check) }}
                </p>
              </td>
              <td>
                <div v-if="publishedLinks(release)" class="download-links">
                  <a
                    class="download-link"
                    :href="publishedLinks(release)!.download"
                    rel="noopener noreferrer"
                    >{{ isFixture(release) ? 'Download test fixture' : 'Download image' }}
                    <span aria-hidden="true">↓</span></a
                  >
                  <div>
                    <a :href="publishedLinks(release)!.checksum" rel="noopener noreferrer"
                      >Checksum</a
                    ><span aria-hidden="true"> / </span
                    ><a :href="publishedLinks(release)!.signature" rel="noopener noreferrer"
                      >Signature</a
                    >
                  </div>
                  <span class="cell-description">{{ formatBytes(release.bytes) }}</span>
                </div>
                <span v-else class="muted">No verified download reported</span>
              </td>
            </tr>
            <tr v-if="!data?.releases.length">
              <td colspan="4" class="empty-cell">
                {{
                  data
                    ? 'No ISO entries have been reported.'
                    : 'ISO entries will appear when the API responds.'
                }}
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <div class="legend">
        <span class="small-label">Reading the states</span
        ><span><b>Not configured</b> — service setup is pending</span
        ><span><b>Delayed</b> — detected update remains unpublished</span
        ><span><b>Failed</b> — latest attempt needs attention</span>
      </div>
    </section>

    <section id="guidance" class="guidance-section" aria-labelledby="guidance-title">
      <div class="section-heading">
        <div>
          <p class="eyebrow">03 / Use with confidence</p>
          <h2 id="guidance-title">Before you switch</h2>
          <p>
            Keep the upstream verification chain intact, from repository metadata to downloaded
            files.
          </p>
        </div>
      </div>
      <div class="guidance-grid">
        <article class="guidance-card">
          <span class="guide-number" aria-hidden="true">01</span>
          <h3>Configure APT deliberately</h3>
          <p>
            Use a reviewed package URL for your exact distribution, release and architecture.
            Replace only the repository base URL in your APT sources; retain suites, components and
            the distribution’s signing key configuration.
          </p>
          <p>
            No generic proxy setting is required. Do not switch a working client to an entry marked
            <strong>Not configured</strong>.
          </p>
          <div class="code-example">
            <span>After configuring an available route</span><code>sudo apt update</code>
          </div>
          <p class="small-copy">
            Keep a copy of your original sources so you can return to an official upstream. Never
            disable signature verification.
          </p>
        </article>
        <article class="guidance-card">
          <span class="guide-number" aria-hidden="true">02</span>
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
              >Ubuntu verification guide <span aria-hidden="true">↗</span></a
            ><a href="https://www.debian.org/CD/verify" rel="noopener noreferrer"
              >Debian verification guide <span aria-hidden="true">↗</span></a
            >
          </div>
          <p class="small-copy">
            Integrity verification detects corruption or substitution. It does not establish that
            trusted upstream software is free from malicious code.
          </p>
        </article>
      </div>
      <p class="privacy-note">
        Traffic statistics use aggregate request counts and byte totals. Download access logs omit
        client IP addresses and requested paths. Request error logs are discarded because they can
        include client identifiers. Anonymous HTTP status counts and service startup diagnostics
        remain available.
      </p>
      <PackageGuide
        :packages="data?.packages || []"
        :stale="stale || !!error || !data"
        :environment="data?.environment ?? 'development'"
      />
    </section>
  </main>

  <footer class="site-footer">
    <div>
      <a class="footer-brand" href="/">SUDO<span aria-hidden="true"> / </span></a>
      <p>
        A student-operated mirror project for university network environments.<br />{{
          environmentLabel
        }}
        service · Best effort · No SLA<br /><a
          href="https://github.com/KevinTan2025/Sunway-Sudo/issues"
          rel="noopener noreferrer"
          >Report an issue or abuse</a
        >
        · Project access required<br /><a href="/third-party-notices.txt">Dependency notices</a>
      </p>
    </div>
    <p class="footer-note">
      This is not an official university mirror.<br /><span v-if="browsePath !== null"
        >Directory information is supplied by the browsing API.</span
      ><span v-else-if="data">API snapshot: {{ formatTime(data.generated_at) }}</span
      ><span v-else-if="alertsPage">Alert records update every 30 seconds.</span
      ><span v-else>No API snapshot received.</span>
    </p>
  </footer>
</template>
