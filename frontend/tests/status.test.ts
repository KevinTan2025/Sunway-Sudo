import { describe, expect, it } from 'vitest'
import {
  formatBytes,
  isFixture,
  parseStatus,
  publishedLinks,
  safeUrl,
  stateInfo,
  type Release,
} from '../src/status'

export const sample = () => ({
  environment: 'development',
  generated_at: '2026-10-02T06:00:00Z',
  version: { version: '0.1.0-dev.1', commit: 'a'.repeat(40) },
  summary: { package_state: 'not_configured', iso_state: 'not_configured' },
  packages: [
    {
      id: 'ubuntu-24.04',
      name: 'Ubuntu',
      version: '24.04',
      architecture: 'amd64',
      health: 'not_configured',
      last_check: null,
      description: 'Binary packages',
      base_url: null,
    },
  ],
  releases: [
    {
      id: 'ubuntu-desktop-24.04',
      distribution: 'Ubuntu',
      version: '24.04',
      variant: 'Desktop',
      architecture: 'amd64',
      state: 'not_configured',
      last_check: null,
      published_at: null,
      checksum_url: null,
      signature_url: null,
      download_url: null,
      queued_at: null,
      bytes: null,
      warning: null,
      provenance: 'unobserved',
    },
  ],
  stats: {
    download_bytes: null,
    cache_hit_ratio: null,
    storage_total_bytes: null,
    storage_free_bytes: null,
  },
  alerts: [],
})

describe('truthful status and publication presentation', () => {
  it('keeps retained-archive availability separate from upstream security support', () => {
    const report = sample()
    const entry = {
      ...report.packages[0],
      id: 'debian-11-amd64',
      health: 'available',
      metadata_policy: 'retained_archive',
      security_support_ended_on: '2026-08-31',
      support_notice: 'Official security updates have stopped.',
    }
    const parsed = parseStatus({ ...report, packages: [entry] }).packages[0]!
    expect(parsed.health).toBe('available')
    expect(parsed.metadata_policy).toBe('retained_archive')
    expect(parsed.security_support_ended_on).toBe('2026-08-31')
    expect(parsed.support_notice).toContain('stopped')
    expect(parseStatus(report).packages[0]?.metadata_policy).toBe('standard')
  })
  it('keeps missing measurements distinct from real zero and recognizes unconfigured states', () => {
    expect(formatBytes(null)).toBe('Not measured')
    expect(formatBytes(0)).toBe('0 B')
    expect(stateInfo('not_configured')).toEqual({ label: 'Not configured', tone: 'neutral' })
    expect(stateInfo('NEW_UNDOCUMENTED_STATE').tone).toBe('neutral')
    expect(stateInfo('FAILED').tone).toBe('danger')
  })
  it('rejects malformed or wrong-environment reports rather than guessing a healthy state', () => {
    expect(() => parseStatus({ ...sample(), environment: 'staging' })).toThrow()
    expect(parseStatus({ ...sample(), environment: 'production' }).environment).toBe('production')
    expect(() => parseStatus({ ...sample(), environment: 'production' }, 'development')).toThrow()
    expect(() => parseStatus({ ...sample(), packages: {} })).toThrow()
    expect(() =>
      parseStatus({ ...sample(), stats: { ...sample().stats, cache_hit_ratio: 101 } }),
    ).toThrow()
    expect(parseStatus(sample()).stats.download_bytes).toBeNull()
  })
  it('accepts absent measurement metadata but rejects invalid windows and source ratios', () => {
    expect(parseStatus(sample()).metrics).toBeNull()
    const metrics = {
      state: 'observed',
      generated_at: '2026-10-02T06:00:00Z',
      window_start: '2026-10-01T06:00:00Z',
      window_seconds: 86400,
      sources: {},
    }
    expect(parseStatus({ ...sample(), metrics }).metrics?.sources.nginx).toBeNull()
    expect(() =>
      parseStatus({ ...sample(), metrics: { ...metrics, window_start: '2026-10-03T06:00:00Z' } }),
    ).toThrow('measurement window')
    expect(() =>
      parseStatus({
        ...sample(),
        metrics: { ...metrics, sources: { acng: { state: 'observed', cache_hit_ratio: 5 } } },
      }),
    ).toThrow('efficiency estimate')
  })
  it('accepts only safe HTTP(S) links and rejects executable URLs and credentials', () => {
    expect(safeUrl('/iso/image.iso', 'https://dev.example.org')).toBe(
      'https://dev.example.org/iso/image.iso',
    )
    expect(safeUrl('https://ubuntu.com/image.iso')).toBe('https://ubuntu.com/image.iso')
    for (const input of [
      'javascript:alert(1)',
      'data:text/html,hi',
      'https://user:pass@example.org',
      'https:\\evil.example',
      '\nhttps://example.org',
    ])
      expect(safeUrl(input)).toBeNull()
  })
  it('requires a recorded publication and all verification links before offering a download', () => {
    const release = sample().releases[0] as Release
    expect(publishedLinks(release)).toBeNull()
    const published = {
      ...release,
      published_at: '2026-10-02T06:00:00Z',
      download_url: '/image.iso',
      checksum_url: '/SHA256SUMS',
      signature_url: '/SHA256SUMS.gpg',
    }
    expect(publishedLinks(published)?.download).toContain('/image.iso')
    expect(publishedLinks({ ...published, signature_url: 'javascript:alert(1)' })).toBeNull()
    expect(isFixture({ ...published, provenance: 'fixture' })).toBe(true)
  })
})
