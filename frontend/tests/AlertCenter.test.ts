import { mount, flushPromises, type VueWrapper } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import AlertCenter from '../src/AlertCenter.vue'
import { parseAlertReport, type OperationalAlert } from '../src/alerts'

function alert(overrides: Partial<OperationalAlert> = {}): OperationalAlert {
  return {
    id: 4,
    fingerprint: 'service:api',
    severity: 'critical',
    code: 'service_failure',
    release_id: null,
    message: 'The checked development service is unavailable.',
    first_seen: '2026-10-02T05:55:00Z',
    last_seen: '2026-10-02T06:00:00Z',
    state: 'open',
    resolved: false,
    resolved_at: null,
    acknowledged: false,
    acknowledged_at: null,
    occurrences: 3,
    reopened_count: 0,
    provenance: 'runtime',
    ...overrides,
  }
}
function report(alerts = [alert()]) {
  return {
    generated_at: new Date().toISOString(),
    alerts,
    counts: {
      open: alerts.filter((a) => a.state === 'open').length,
      acknowledged: alerts.filter((a) => a.state === 'acknowledged').length,
      resolved: alerts.filter((a) => a.state === 'resolved').length,
    },
  }
}
const response = (body: unknown, status = 200) =>
  Promise.resolve({
    ok: status >= 200 && status < 300,
    status,
    headers: new Headers({ 'content-type': 'application/json' }),
    json: async () => body,
  } as Response)
let wrapper: VueWrapper | undefined
beforeEach(() => {
  vi.useFakeTimers()
  vi.setSystemTime('2026-10-02T06:00:00Z')
  Object.defineProperty(document, 'hidden', { configurable: true, value: false })
})
afterEach(() => {
  wrapper?.unmount()
  wrapper = undefined
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe('internal alert center', () => {
  it('renders public records without operator controls or a false recovery claim', async () => {
    const fetchMock = vi.fn(() => response(report([alert()])))
    vi.stubGlobal('fetch', fetchMock)
    wrapper = mount(AlertCenter)
    await flushPromises()
    expect(wrapper.find('.acknowledge-button').exists()).toBe(false)
    expect(wrapper.text()).toContain('Read-only view')
    expect(wrapper.text()).toContain('Awaiting operator attention')
    expect(wrapper.text()).not.toContain('Recovery recorded')
    expect(
      fetchMock.mock.calls.every(
        (call) => call.length === 0 || !JSON.stringify(call).includes('POST'),
      ),
    ).toBe(true)
  })
  it('uses the separate production operator URL for an authenticated acknowledgement', async () => {
    const fetchMock = vi.fn((_path: string, options: RequestInit) =>
      options.method === 'POST' ? response({}, 403) : response(report([alert()])),
    )
    vi.stubGlobal('fetch', fetchMock)
    wrapper = mount(AlertCenter, { props: { canAcknowledge: true, operatorApi: true } })
    await flushPromises()
    await wrapper.find('.acknowledge-button').trigger('click')
    await flushPromises()
    expect(fetchMock).toHaveBeenCalledWith(
      '/operator/api/v1/alerts/4/acknowledge',
      expect.objectContaining({ method: 'POST', body: '{}' }),
    )
    expect(wrapper.text()).toContain('not authorized')
  })
  it('renders actual alert lifecycle, provenance and history without equating acknowledgement with recovery', async () => {
    const entries = [
      alert(),
      alert({
        id: 5,
        provenance: 'fixture',
        state: 'acknowledged',
        acknowledged: true,
        acknowledged_at: '2026-10-02T05:59:00Z',
      }),
      alert({ id: 6, state: 'resolved', resolved: true, resolved_at: '2026-10-02T06:00:00Z' }),
    ]
    vi.stubGlobal(
      'fetch',
      vi.fn(() => response(report(entries))),
    )
    wrapper = mount(AlertCenter, { props: { canAcknowledge: true } })
    await flushPromises()
    expect(wrapper.findAll('.alert-record')).toHaveLength(3)
    expect(wrapper.text()).toContain('Test fixture · simulated condition')
    expect(wrapper.text()).toContain('Waiting for observed recovery')
    expect(wrapper.text()).toContain('Recovery recorded')
    expect(wrapper.findAll('.acknowledge-button')).toHaveLength(1)
    expect(wrapper.text()).toContain('2026-10-02 05:55:00 UTC')
  })
  it('posts protected JSON acknowledgement, then refreshes the actual server record', async () => {
    let current = alert()
    const fetchMock = vi.fn((_path: string, options: RequestInit) => {
      if (options.method === 'POST') {
        current = alert({
          state: 'acknowledged',
          acknowledged: true,
          acknowledged_at: '2026-10-02T06:00:00Z',
        })
        return response({ alert: current })
      }
      return response(report([current]))
    })
    vi.stubGlobal('fetch', fetchMock)
    wrapper = mount(AlertCenter, { props: { canAcknowledge: true } })
    await flushPromises()
    await wrapper.find('.acknowledge-button').trigger('click')
    await flushPromises()
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/alerts/4/acknowledge',
      expect.objectContaining({
        method: 'POST',
        credentials: 'same-origin',
        body: '{}',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
          'X-SUDO-Request': 'acknowledge-alert',
        },
      }),
    )
    expect(wrapper.text()).toContain('Acknowledgement saved')
    expect(wrapper.text()).toContain('Waiting for observed recovery')
    expect(wrapper.text()).not.toContain('Recovery recorded')
    expect(wrapper.find('.acknowledge-button').exists()).toBe(false)
  })
  it('does not claim an acknowledgement when the write is rejected', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn((_path: string, options: RequestInit) =>
        options.method === 'POST' ? response({}, 403) : response(report()),
      ),
    )
    wrapper = mount(AlertCenter, { props: { canAcknowledge: true } })
    await flushPromises()
    await wrapper.find('.acknowledge-button').trigger('click')
    await flushPromises()
    expect(wrapper.find('[role="alert"]').text()).toContain('No acknowledgement has been confirmed')
    expect(wrapper.text()).toContain('not authorized')
    expect(wrapper.find('.acknowledge-button').exists()).toBe(true)
    expect(wrapper.text()).not.toContain('Acknowledgement saved')
  })
  it('handles a recovery race by refreshing instead of falsely acknowledging a resolved alert', async () => {
    let recovered = false
    vi.stubGlobal(
      'fetch',
      vi.fn((_path: string, options: RequestInit) => {
        if (options.method === 'POST') {
          recovered = true
          return response({}, 409)
        }
        return response(
          report([
            recovered
              ? alert({ state: 'resolved', resolved: true, resolved_at: '2026-10-02T06:00:00Z' })
              : alert(),
          ]),
        )
      }),
    )
    wrapper = mount(AlertCenter, { props: { canAcknowledge: true } })
    await flushPromises()
    await wrapper.find('.acknowledge-button').trigger('click')
    await flushPromises()
    expect(wrapper.text()).toContain('already recovered')
    expect(wrapper.text()).toContain('Recovery recorded')
    expect(wrapper.text()).not.toContain('Acknowledgement saved')
  })
  it('requests the chosen server filter and preserves previous results with an explicit stale warning on failure', async () => {
    const fetchMock = vi.fn(() => response(report()))
    vi.stubGlobal('fetch', fetchMock)
    wrapper = mount(AlertCenter, { props: { canAcknowledge: true } })
    await flushPromises()
    fetchMock.mockRejectedValue(new Error('Connection lost'))
    const resolved = wrapper
      .findAll('.alert-filters button')
      .find((button) => button.text().startsWith('Resolved'))!
    await resolved.trigger('click')
    await flushPromises()
    expect(fetchMock).toHaveBeenLastCalledWith('/api/v1/alerts?state=resolved', expect.anything())
    expect(wrapper.find('[role="alert"]').text()).toContain('previous “All alerts” report')
    expect(wrapper.findAll('.alert-record')).toHaveLength(1)
    expect(wrapper.find('.acknowledge-button').attributes('disabled')).toBeDefined()
  })
  it('treats an empty report as no recorded alerts, not proof of service health', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(() => response(report([]))),
    )
    wrapper = mount(AlertCenter, { props: { canAcknowledge: true } })
    await flushPromises()
    expect(wrapper.text()).toContain('No alerts have been recorded')
    expect(wrapper.text()).toContain('does not confirm the health')
    expect(wrapper.find('.acknowledge-button').exists()).toBe(false)
  })
  it('rejects contradictory lifecycle data instead of displaying a false recovery', () => {
    expect(() =>
      parseAlertReport(report([alert({ state: 'resolved', resolved: false, resolved_at: null })])),
    ).toThrow('do not agree')
    expect(() =>
      parseAlertReport(report([alert({ state: 'acknowledged', acknowledged: false })])),
    ).toThrow('do not agree')
  })
  it('pauses its own polling while hidden and resumes when visible', async () => {
    const fetchMock = vi.fn(() => response(report()))
    vi.stubGlobal('fetch', fetchMock)
    wrapper = mount(AlertCenter, { props: { canAcknowledge: true } })
    await flushPromises()
    await vi.advanceTimersByTimeAsync(30_000)
    expect(fetchMock).toHaveBeenCalledTimes(2)
    Object.defineProperty(document, 'hidden', { configurable: true, value: true })
    document.dispatchEvent(new Event('visibilitychange'))
    await vi.advanceTimersByTimeAsync(60_000)
    expect(fetchMock).toHaveBeenCalledTimes(2)
    Object.defineProperty(document, 'hidden', { configurable: true, value: false })
    document.dispatchEvent(new Event('visibilitychange'))
    await flushPromises()
    expect(fetchMock).toHaveBeenCalledTimes(3)
  })
})
