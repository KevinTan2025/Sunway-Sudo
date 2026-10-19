import { computed, onMounted, onUnmounted, ref } from 'vue'
import {
  parseAcknowledgement,
  parseAlertReport,
  type AlertFilter,
  type AlertReport,
  type OperationalAlert,
} from './alerts'

export function useAlerts(options: { canAcknowledge: boolean; operatorApi: boolean }) {
  const report = ref<AlertReport | null>(null),
    filter = ref<AlertFilter>('all'),
    shownFilter = ref<AlertFilter>('all')
  const loading = ref(false),
    error = ref(''),
    actionError = ref(''),
    actionMessage = ref(''),
    acknowledging = ref<number | null>(null)
  const clock = ref(Date.now())
  let controller: AbortController | undefined, actionController: AbortController | undefined
  let sequence = 0,
    actionSequence = 0,
    timer: ReturnType<typeof setInterval> | undefined
  const stale = computed(
    () =>
      !!report.value &&
      (!!error.value ||
        shownFilter.value !== filter.value ||
        clock.value - Date.parse(report.value.generated_at) > 90_000),
  )
  async function refresh() {
    if (document.hidden || acknowledging.value !== null) return
    controller?.abort()
    const request = ++sequence,
      requestedFilter = filter.value
    const active = new AbortController()
    controller = active
    let timedOut = false
    const timeout = setTimeout(() => {
      timedOut = true
      active.abort()
    }, 10_000)
    loading.value = true
    try {
      const response = await fetch(`/api/v1/alerts?state=${requestedFilter}`, {
        signal: active.signal,
        credentials: 'same-origin',
        cache: 'no-store',
        headers: { Accept: 'application/json' },
      })
      if (!response.ok)
        throw new Error(
          response.status === 401
            ? 'Sign in to view the alert center.'
            : `The alert service returned HTTP ${response.status}.`,
        )
      if (!response.headers.get('content-type')?.includes('application/json'))
        throw new Error('The alert service returned an unexpected response.')
      const next = parseAlertReport(await response.json())
      if (request !== sequence || active.signal.aborted) return
      report.value = next
      shownFilter.value = requestedFilter
      error.value = ''
      clock.value = Date.now()
    } catch (cause) {
      if (request !== sequence || (active.signal.aborted && !timedOut)) return
      error.value = timedOut
        ? 'The alert request timed out. Please retry.'
        : cause instanceof Error
          ? cause.message
          : 'The alert service could not be reached.'
    } finally {
      clearTimeout(timeout)
      if (request === sequence) loading.value = false
    }
  }
  function selectFilter(value: AlertFilter) {
    filter.value = value
    void refresh()
  }
  async function acknowledge(alert: OperationalAlert) {
    if (
      !options.canAcknowledge ||
      alert.state !== 'open' ||
      stale.value ||
      loading.value ||
      acknowledging.value !== null
    )
      return
    controller?.abort()
    ++sequence
    loading.value = false
    actionError.value = ''
    actionMessage.value = ''
    acknowledging.value = alert.id
    const active = new AbortController()
    actionController = active
    const request = ++actionSequence
    let timedOut = false,
      refreshAfter = false
    const timeout = setTimeout(() => {
      timedOut = true
      active.abort()
    }, 10_000)
    try {
      const response = await fetch(
        `${options.operatorApi ? '/operator' : ''}/api/v1/alerts/${alert.id}/acknowledge`,
        {
          method: 'POST',
          credentials: 'same-origin',
          signal: active.signal,
          cache: 'no-store',
          headers: {
            Accept: 'application/json',
            'Content-Type': 'application/json',
            'X-SUDO-Request': 'acknowledge-alert',
          },
          body: JSON.stringify({}),
        },
      )
      if (request !== actionSequence) return
      if (response.status === 409) {
        actionMessage.value =
          'This alert has already recovered. Its current state will be refreshed.'
        refreshAfter = true
        return
      }
      if (!response.ok)
        throw new Error(
          response.status === 403
            ? 'Acknowledgement was not authorized. Check your operator sign-in and the configured access policy.'
            : response.status === 404
              ? 'This alert no longer exists. Refresh the list.'
              : `Acknowledgement failed with HTTP ${response.status}.`,
        )
      if (!response.headers.get('content-type')?.includes('application/json'))
        throw new Error('Acknowledgement could not be verified. Refresh the list before retrying.')
      const confirmed = parseAcknowledgement(await response.json(), alert.id)
      if (request !== actionSequence || active.signal.aborted) return
      if (report.value) {
        report.value.alerts = report.value.alerts.map((item) =>
          item.id === confirmed.id ? confirmed : item,
        )
      }
      actionMessage.value =
        'Acknowledgement saved. The underlying condition remains active until recovery is observed.'
      refreshAfter = true
    } catch (cause) {
      if (request !== actionSequence || (active.signal.aborted && !timedOut)) return
      actionError.value = timedOut
        ? 'The acknowledgement timed out and may have reached the server. Refresh the list before retrying.'
        : cause instanceof Error
          ? cause.message
          : 'Acknowledgement could not be verified. Refresh the list before retrying.'
    } finally {
      clearTimeout(timeout)
      if (request === actionSequence) {
        acknowledging.value = null
        if (refreshAfter) await refresh()
      }
    }
  }
  function visibilityChanged() {
    clock.value = Date.now()
    if (document.hidden) {
      controller?.abort()
      ++sequence
      loading.value = false
      actionController?.abort()
      ++actionSequence
      acknowledging.value = null
    } else void refresh()
  }
  onMounted(() => {
    void refresh()
    timer = setInterval(() => {
      clock.value = Date.now()
      if (!document.hidden && !loading.value) void refresh()
    }, 30_000)
    document.addEventListener('visibilitychange', visibilityChanged)
  })
  onUnmounted(() => {
    ++sequence
    ++actionSequence
    controller?.abort()
    actionController?.abort()
    clearInterval(timer)
    document.removeEventListener('visibilitychange', visibilityChanged)
  })
  return {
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
  }
}
