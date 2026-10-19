import type { Environment } from './environment'

export interface Version {
  version: string
  commit: string
  environment?: Environment
}
export interface PackageEntry {
  id: string
  name: string
  version: string
  architecture: string
  health: string
  last_check: string | null
  description: string | null
  base_url: string | null
  metadata_policy?: 'standard' | 'retained_archive'
  security_support_ended_on?: string | null
  support_notice?: string | null
  sync?: SyncTiming | null
}
export interface SyncTiming {
  mode: 'on_demand' | 'scheduled'
  state: string
  last_sync_at: string | null
  started_at: string | null
  next_sync_at: string | null
  next_check_at: string | null
  schedule_state: 'observed' | 'stale' | 'unavailable' | 'not_configured'
}
export interface Release {
  id: string
  distribution: string
  version: string
  variant: string
  architecture: string
  state: string
  last_check: string | null
  published_at: string | null
  checksum_url: string | null
  signature_url: string | null
  download_url: string | null
  queued_at: string | null
  bytes: number | null
  warning: string | null
  provenance: string | null
  support_notice?: string | null
  sync?: SyncTiming | null
}
export interface MeasurementSource {
  state: string
  coverage: string | null
  last_event_at: string | null
  download_bytes: number | null
  cache_hit_ratio: number | null
  cache_hit_ratio_basis: string | null
}
export interface Measurements {
  state: string
  generated_at: string | null
  window_start: string | null
  window_seconds: number | null
  sources: { nginx: MeasurementSource | null; acng: MeasurementSource | null }
}
export interface StatusDocument {
  environment: Environment
  generated_at: string
  version: Version
  summary: { package_state: string; iso_state: string }
  packages: PackageEntry[]
  releases: Release[]
  stats: {
    download_bytes: number | null
    cache_hit_ratio: number | null
    storage_total_bytes: number | null
    storage_free_bytes: number | null
  }
  metrics: Measurements | null
  alerts: { message: string; severity: string }[]
}
type ObjectValue = Record<string, unknown>
const object = (value: unknown): ObjectValue => {
  if (!value || typeof value !== 'object' || Array.isArray(value))
    throw new Error('Unexpected API response format.')
  return value as ObjectValue
}
const text = (value: unknown): string => {
  if (typeof value !== 'string' || !value.trim()) throw new Error('Unexpected API response format.')
  return value
}
const optionalText = (value: unknown): string | null => (value == null ? null : text(value))
const number = (value: unknown): number | null => {
  if (value == null) return null
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0)
    throw new Error('Unexpected API measurement.')
  return value
}
const timestamp = (value: unknown): string | null => {
  const result = optionalText(value)
  if (result && (!Number.isFinite(Date.parse(result)) || !/(Z|[+-]00:00)$/i.test(result)))
    throw new Error('Unexpected API timestamp.')
  return result
}
const array = (value: unknown): unknown[] => {
  if (!Array.isArray(value)) throw new Error('Unexpected API response format.')
  return value
}
export function parseVersion(value: unknown): Version {
  const data = object(value)
  if (
    data.environment !== undefined &&
    data.environment !== 'development' &&
    data.environment !== 'production'
  )
    throw new Error('Unsupported API environment.')
  return {
    version: text(data.version),
    commit: text(data.commit),
    ...(data.environment === undefined ? {} : { environment: data.environment as Environment }),
  }
}
function parseSync(value: unknown, expectedMode: SyncTiming['mode']): SyncTiming | null {
  if (value == null) return null
  const sync = object(value),
    mode = text(sync.mode),
    state = text(sync.state),
    scheduleState = text(sync.schedule_state)
  if (
    mode !== expectedMode ||
    ![
      'checking',
      'idle',
      'syncing',
      'verifying',
      'publishing',
      'queued',
      'retry_scheduled',
      'failed',
      'unknown',
      'not_configured',
    ].includes(state) ||
    !['observed', 'stale', 'unavailable', 'not_configured'].includes(scheduleState)
  )
    throw new Error('Unexpected synchronization schedule.')
  const result = {
    mode: mode as SyncTiming['mode'],
    state,
    last_sync_at: timestamp(sync.last_sync_at),
    started_at: timestamp(sync.started_at),
    next_sync_at: timestamp(sync.next_sync_at),
    next_check_at: timestamp(sync.next_check_at),
    schedule_state: scheduleState as SyncTiming['schedule_state'],
  }
  if (result.mode === 'on_demand' && (result.last_sync_at || result.next_sync_at))
    throw new Error('Unexpected on-demand synchronization timestamp.')
  return result
}
function parseMeasurements(value: unknown): Measurements | null {
  if (value == null) return null
  const m = object(value),
    sources = object(m.sources)
  const source = (value: unknown): MeasurementSource | null => {
    if (value == null) return null
    const s = object(value),
      ratio = number(s.cache_hit_ratio)
    if (ratio !== null && ratio > 1) throw new Error('Unexpected cache efficiency estimate.')
    return {
      state: text(s.state),
      coverage: optionalText(s.coverage),
      last_event_at: timestamp(s.last_event_at),
      download_bytes: number(s.download_bytes),
      cache_hit_ratio: ratio,
      cache_hit_ratio_basis: optionalText(s.cache_hit_ratio_basis),
    }
  }
  const generated = timestamp(m.generated_at),
    start = timestamp(m.window_start),
    duration = number(m.window_seconds)
  if (generated && start && Date.parse(start) > Date.parse(generated))
    throw new Error('Unexpected measurement window.')
  return {
    state: text(m.state),
    generated_at: generated,
    window_start: start,
    window_seconds: duration,
    sources: { nginx: source(sources.nginx), acng: source(sources.acng) },
  }
}
export function parseStatus(value: unknown, expectedEnvironment?: Environment): StatusDocument {
  const data = object(value),
    summary = object(data.summary),
    stats = object(data.stats)
  if (
    (data.environment !== 'development' && data.environment !== 'production') ||
    (expectedEnvironment !== undefined && data.environment !== expectedEnvironment)
  )
    throw new Error('The API environment does not match this service.')
  const generated = timestamp(data.generated_at)
  if (!generated) throw new Error('The API did not provide a generation time.')
  const ratio = number(stats.cache_hit_ratio)
  if (ratio !== null && ratio > 1) throw new Error('Unexpected cache hit ratio.')
  return {
    environment: data.environment,
    generated_at: generated,
    version: parseVersion(data.version),
    summary: { package_state: text(summary.package_state), iso_state: text(summary.iso_state) },
    packages: array(data.packages).map((entry) => {
      const p = object(entry)
      return {
        id: text(p.id),
        name: text(p.name),
        version: text(p.version),
        architecture: text(p.architecture),
        health: text(p.health),
        last_check: timestamp(p.last_check),
        description: optionalText(p.description),
        base_url: optionalText(p.base_url),
        metadata_policy: p.metadata_policy === 'retained_archive' ? 'retained_archive' : 'standard',
        security_support_ended_on: optionalText(p.security_support_ended_on),
        support_notice: optionalText(p.support_notice),
        sync: parseSync(p.sync, 'on_demand'),
      }
    }),
    releases: array(data.releases).map((entry) => {
      const r = object(entry)
      return {
        id: text(r.id),
        distribution: text(r.distribution),
        version: text(r.version),
        variant: text(r.variant),
        architecture: text(r.architecture),
        state: text(r.state),
        last_check: timestamp(r.last_check),
        published_at: timestamp(r.published_at),
        checksum_url: optionalText(r.checksum_url),
        signature_url: optionalText(r.signature_url),
        download_url: optionalText(r.download_url),
        queued_at: timestamp(r.queued_at),
        bytes: number(r.bytes),
        warning: optionalText(r.warning),
        provenance: optionalText(r.provenance),
        support_notice: optionalText(r.support_notice),
        sync: parseSync(r.sync, 'scheduled'),
      }
    }),
    stats: {
      download_bytes: number(stats.download_bytes),
      cache_hit_ratio: ratio,
      storage_total_bytes: number(stats.storage_total_bytes),
      storage_free_bytes: number(stats.storage_free_bytes),
    },
    metrics: parseMeasurements(data.metrics),
    alerts: array(data.alerts).map((entry) => {
      if (typeof entry === 'string') return { message: entry, severity: 'warning' }
      const alert = object(entry)
      return {
        message: text(alert.message),
        severity: typeof alert.severity === 'string' ? alert.severity : 'warning',
      }
    }),
  }
}

const states: Record<string, { label: string; tone: string }> = {
  unknown: { label: 'Unknown', tone: 'neutral' },
  not_configured: { label: 'Not configured', tone: 'neutral' },
  available: { label: 'Available', tone: 'good' },
  up_to_date: { label: 'Up to date', tone: 'good' },
  degraded: { label: 'Degraded', tone: 'warning' },
  unavailable: { label: 'Unavailable', tone: 'danger' },
  checking: { label: 'Checking', tone: 'active' },
  idle: { label: 'Idle', tone: 'neutral' },
  queued: { label: 'Queued', tone: 'active' },
  update_pending: { label: 'Update pending', tone: 'active' },
  pending: { label: 'Pending', tone: 'active' },
  syncing: { label: 'Syncing', tone: 'active' },
  synchronizing: { label: 'Syncing', tone: 'active' },
  updating: { label: 'Updating', tone: 'active' },
  verifying: { label: 'Verifying', tone: 'active' },
  publishing: { label: 'Publishing', tone: 'active' },
  delayed: { label: 'Delayed', tone: 'warning' },
  failed: { label: 'Failed', tone: 'danger' },
  retry_scheduled: { label: 'Retry scheduled', tone: 'warning' },
}
export function stateInfo(value: string | undefined) {
  return (
    states[(value || '').toLowerCase().replaceAll(' ', '_')] || {
      label: 'Unrecognized state',
      tone: 'neutral',
    }
  )
}
export function formatTime(value: string | null | undefined): string {
  if (!value || !Number.isFinite(Date.parse(value))) return 'Not recorded'
  return new Date(value)
    .toISOString()
    .replace('T', ' ')
    .replace(/\.\d{3}Z$/, ' UTC')
}
export function formatBytes(value: number | null | undefined): string {
  if (value == null) return 'Not measured'
  if (value === 0) return '0 B'
  const i = Math.min(Math.floor(Math.log(value) / Math.log(1024)), 4)
  return `${(value / 1024 ** i).toLocaleString('en', { maximumFractionDigits: 1 })} ${['B', 'KiB', 'MiB', 'GiB', 'TiB'][i]}`
}
export function safeUrl(
  value: string | null | undefined,
  base = window.location.origin,
): string | null {
  if (!value || /[\u0000-\u0020\u007f]/.test(value) || value.includes('\\')) return null
  try {
    const url = new URL(value, base)
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) return null
    return url.href
  } catch {
    return null
  }
}
export function isFixture(release: Release): boolean {
  return /fixture|synthetic|test/i.test(release.provenance || '')
}
export function publishedLinks(release: Release) {
  // Publication is an explicit API fact. Pending updates may still serve a last verified release.
  if (
    !release.published_at ||
    !safeUrl(release.download_url) ||
    !safeUrl(release.checksum_url) ||
    !safeUrl(release.signature_url)
  )
    return null
  return {
    download: safeUrl(release.download_url)!,
    checksum: safeUrl(release.checksum_url)!,
    signature: safeUrl(release.signature_url)!,
  }
}
