import { computed, onMounted, onUnmounted, ref } from 'vue'
import { parseStatus, parseVersion, type StatusDocument, type Version } from './status'
import { environmentForOrigin } from './environment'

export function useStatus() {
  const data = ref<StatusDocument | null>(null),
    version = ref<Version | null>(null)
  const loading = ref(false),
    error = ref(''),
    versionError = ref(false)
  const paused = ref(document.hidden),
    observedAt = ref<string | null>(null),
    clock = ref(Date.now())
  let timer: ReturnType<typeof setInterval> | undefined
  let controller: AbortController | undefined
  let sequence = 0
  const stale = computed(
    () =>
      !!data.value && (!!error.value || clock.value - Date.parse(data.value.generated_at) > 90_000),
  )
  async function fetchJson(path: string, signal: AbortSignal) {
    const response = await fetch(path, {
      signal,
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { Accept: 'application/json' },
    })
    if (!response.ok)
      throw new Error(
        response.status === 401
          ? 'Authentication is required. Sign in and retry.'
          : `The status service returned HTTP ${response.status}.`,
      )
    if (!response.headers.get('content-type')?.includes('application/json'))
      throw new Error('The API returned an unexpected response. Please retry.')
    return response.json() as Promise<unknown>
  }
  async function refresh() {
    if (document.hidden) return
    controller?.abort()
    const request = ++sequence
    controller = new AbortController()
    const active = controller
    let timedOut = false
    const timeout = setTimeout(() => {
      timedOut = true
      active.abort()
    }, 10_000)
    loading.value = true
    try {
      const [statusResult, versionResult] = await Promise.allSettled([
        fetchJson('/api/v1/status', active.signal).then((value) =>
          parseStatus(value, environmentForOrigin(window.location.origin) ?? undefined),
        ),
        fetchJson('/api/v1/version', active.signal).then(parseVersion),
      ])
      if (request !== sequence || (active.signal.aborted && !timedOut)) return
      if (statusResult.status === 'rejected') throw statusResult.reason
      data.value = statusResult.value
      observedAt.value = new Date().toISOString()
      clock.value = Date.now()
      error.value = ''
      version.value = versionResult.status === 'fulfilled' ? versionResult.value : null
      versionError.value = versionResult.status === 'rejected'
    } catch (cause) {
      if (request !== sequence || (active.signal.aborted && !timedOut)) return
      error.value = timedOut
        ? 'The status request timed out. Please retry.'
        : cause instanceof Error
          ? cause.message
          : 'The status service could not be reached.'
    } finally {
      clearTimeout(timeout)
      if (request === sequence) loading.value = false
    }
  }
  function visibilityChanged() {
    paused.value = document.hidden
    clock.value = Date.now()
    if (document.hidden) {
      controller?.abort()
      ++sequence
      loading.value = false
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
    controller?.abort()
    clearInterval(timer)
    document.removeEventListener('visibilitychange', visibilityChanged)
  })
  return { data, version, loading, error, versionError, paused, observedAt, stale, refresh }
}
