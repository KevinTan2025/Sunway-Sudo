import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import SyncTimeline from '../src/SyncTimeline.vue'
import { parseStatus, type SyncTiming } from '../src/status'

const timing = (values: Partial<SyncTiming> = {}): SyncTiming => ({
  mode: 'scheduled',
  state: 'idle',
  last_sync_at: '2026-10-09T02:00:00Z',
  started_at: null,
  next_sync_at: null,
  next_check_at: '2026-10-09T06:00:00Z',
  schedule_state: 'observed',
  ...values,
})

describe('synchronization timeline', () => {
  it('distinguishes the last publication from the next update check', () => {
    const wrapper = mount(SyncTimeline, { props: { kind: 'iso', sync: timing() } })
    expect(wrapper.text()).toContain('Last sync')
    expect(wrapper.text()).toContain('2026-10-09 02:00:00 UTC')
    expect(wrapper.text()).toContain('Verified publication')
    expect(wrapper.text()).toContain('Next update check')
    expect(wrapper.text()).toContain('2026-10-09 06:00:00 UTC')
    expect(wrapper.text()).toContain('Idle')
  })
  it('shows actual running work and its start time', () => {
    const wrapper = mount(SyncTimeline, {
      props: {
        kind: 'iso',
        sync: timing({ state: 'syncing', started_at: '2026-10-09T05:40:00Z' }),
      },
    })
    expect(wrapper.text()).toContain('Syncing')
    expect(wrapper.text()).toContain('Since 2026-10-09 05:40:00 UTC')
  })
  it('labels overdue queued eligibility without promising a start time', () => {
    const wrapper = mount(SyncTimeline, {
      props: {
        kind: 'iso',
        sync: timing({ state: 'retry_scheduled', next_sync_at: '2026-10-09T05:55:00Z' }),
        reportAt: '2026-10-09T06:00:00Z',
      },
    })
    expect(wrapper.text()).toContain('Next sync')
    expect(wrapper.text()).toContain('Eligible since 2026-10-09 05:55:00 UTC')
    expect(wrapper.text()).toContain('start depends on the queue')
  })
  it('updates queued eligibility when a new report crosses an unchanged deadline', async () => {
    const sync = timing({ state: 'queued', next_sync_at: '2026-10-09T06:00:00Z' })
    const wrapper = mount(SyncTimeline, {
      props: { kind: 'iso', sync, reportAt: '2026-10-09T05:59:30Z' },
    })
    expect(wrapper.text()).not.toContain('Eligible since')
    await wrapper.setProps({ sync: { ...sync }, reportAt: '2026-10-09T06:00:00Z' })
    expect(wrapper.text()).toContain('Eligible since 2026-10-09 06:00:00 UTC')
  })
  it('describes on-demand packages using metadata checks rather than full synchronization', () => {
    const wrapper = mount(SyncTimeline, {
      props: {
        kind: 'apt',
        lastCheck: '2026-10-09T05:55:00Z',
        sync: timing({ mode: 'on_demand', last_sync_at: null }),
      },
    })
    expect(wrapper.text()).toContain('Last metadata check')
    expect(wrapper.text()).toContain('Next metadata check')
    expect(wrapper.text()).toContain('On-demand cache')
    expect(wrapper.text()).not.toContain('Verified publication')
  })
  it.each(['stale', 'unavailable'] as const)(
    'hides an unusable %s timer deadline',
    (schedule_state) => {
      const wrapper = mount(SyncTimeline, {
        props: { kind: 'iso', sync: timing({ schedule_state }) },
      })
      expect(wrapper.text()).not.toContain('2026-10-09 06:00:00 UTC')
      expect(wrapper.text()).toContain('Not reported')
    },
  )
  it('hides live activity and all future estimates when the entire API snapshot is stale', () => {
    const wrapper = mount(SyncTimeline, {
      props: {
        kind: 'iso',
        stale: true,
        sync: timing({
          state: 'syncing',
          started_at: '2026-10-09T05:40:00Z',
          next_sync_at: '2026-10-09T05:55:00Z',
        }),
      },
    })
    expect(wrapper.text()).toContain('Unknown')
    expect(wrapper.text()).toContain('Current activity unconfirmed')
    expect(wrapper.text()).not.toContain('Syncing')
    expect(wrapper.text()).not.toContain('05:40:00')
    expect(wrapper.text()).not.toContain('05:55:00')
    expect(wrapper.text()).not.toContain('06:00:00')
    expect(wrapper.text()).toContain('02:00:00')
  })
  it('keeps legacy publication time visible while treating absent schedules as unreported', () => {
    const wrapper = mount(SyncTimeline, {
      props: { kind: 'iso', lastPublished: '2026-10-09T02:00:00Z' },
    })
    expect(wrapper.text()).toContain('02:00:00')
    expect(wrapper.text()).toContain('Unknown')
    expect(wrapper.text()).toContain('Schedule not reported')
  })
})

describe('sync API validation', () => {
  const snapshot = (sync: unknown) => ({
    environment: 'development',
    generated_at: '2026-10-09T06:00:00Z',
    version: { version: 'test', commit: 'test' },
    summary: { package_state: 'available', iso_state: 'unknown' },
    packages: [
      { id: 'test', name: 'Test', version: '1', architecture: 'amd64', health: 'available', sync },
    ],
    releases: [],
    stats: {},
    alerts: [],
  })
  it('accepts additive timing and keeps older API snapshots compatible', () => {
    expect(
      parseStatus(snapshot(timing({ mode: 'on_demand', last_sync_at: null }))).packages[0].sync
        ?.next_check_at,
    ).toBe('2026-10-09T06:00:00Z')
    expect(parseStatus(snapshot(undefined)).packages[0].sync).toBeNull()
  })
  it.each([
    timing({ next_check_at: '2026-10-09T06:00:00+08:00' }),
    { ...timing(), mode: 'fictional' },
    { ...timing(), state: 'fictional' },
    { ...timing(), schedule_state: 'fictional' },
    { ...timing(), mode: ['on_demand'] },
    { ...timing(), mode: 'on_demand', last_sync_at: null, state: ['idle'] },
    { ...timing(), mode: 'on_demand', last_sync_at: null, schedule_state: ['observed'] },
    timing({ mode: 'on_demand' }),
  ])('rejects invalid or invented timing semantics', (sync) => {
    expect(() => parseStatus(snapshot(sync))).toThrow()
  })
})
