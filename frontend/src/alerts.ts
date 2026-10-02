export type AlertState = 'open' | 'acknowledged' | 'resolved'
export type AlertFilter = AlertState | 'all'
export interface OperationalAlert {
  id: number
  fingerprint: string
  severity: 'info' | 'warning' | 'critical'
  code: string
  release_id: string | null
  message: string
  first_seen: string | null
  last_seen: string | null
  state: AlertState
  resolved: boolean
  resolved_at: string | null
  acknowledged: boolean
  acknowledged_at: string | null
  occurrences: number
  reopened_count: number
  provenance: 'runtime' | 'fixture' | 'unobserved'
}
export interface AlertReport {
  generated_at: string
  alerts: OperationalAlert[]
  counts: Record<AlertState, number>
}
function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value))
    throw new Error('The alert service returned an unexpected response.')
  return value as Record<string, unknown>
}
function text(value: unknown): string {
  if (typeof value !== 'string' || !value.trim())
    throw new Error('The alert service returned an unexpected field.')
  return value
}
function integer(value: unknown): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0)
    throw new Error('The alert service returned an invalid count or identifier.')
  return value
}
function time(value: unknown): string | null {
  if (value === null) return null
  const result = text(value)
  if (!/(Z|[+-]00:00)$/i.test(result) || !Number.isFinite(Date.parse(result)))
    throw new Error('The alert service returned an invalid timestamp.')
  return result
}
export function parseAlert(value: unknown): OperationalAlert {
  const a = object(value)
  if (
    !['open', 'acknowledged', 'resolved'].includes(text(a.state)) ||
    !['info', 'warning', 'critical'].includes(text(a.severity)) ||
    !['runtime', 'fixture', 'unobserved'].includes(text(a.provenance))
  )
    throw new Error('The alert service returned an unrecognized state.')
  if (typeof a.acknowledged !== 'boolean' || typeof a.resolved !== 'boolean')
    throw new Error('The alert service returned an invalid lifecycle.')
  const state = a.state as AlertState,
    resolvedAt = time(a.resolved_at),
    acknowledgedAt = time(a.acknowledged_at)
  if (
    (state === 'resolved') !== a.resolved ||
    (state === 'resolved' && !resolvedAt) ||
    (state === 'acknowledged' && (!a.acknowledged || !acknowledgedAt))
  )
    throw new Error('The alert lifecycle fields do not agree.')
  const id = integer(a.id)
  if (!id) throw new Error('The alert identifier is invalid.')
  return {
    id,
    fingerprint: text(a.fingerprint),
    severity: a.severity as OperationalAlert['severity'],
    code: text(a.code),
    release_id: a.release_id === null ? null : text(a.release_id),
    message: text(a.message),
    first_seen: time(a.first_seen),
    last_seen: time(a.last_seen),
    state,
    resolved: a.resolved,
    resolved_at: resolvedAt,
    acknowledged: a.acknowledged,
    acknowledged_at: acknowledgedAt,
    occurrences: integer(a.occurrences),
    reopened_count: integer(a.reopened_count),
    provenance: a.provenance as OperationalAlert['provenance'],
  }
}
export function parseAlertReport(value: unknown): AlertReport {
  const report = object(value),
    counts = object(report.counts),
    generated = time(report.generated_at)
  if (!generated || !Array.isArray(report.alerts))
    throw new Error('The alert service returned an incomplete report.')
  return {
    generated_at: generated,
    alerts: report.alerts.map(parseAlert),
    counts: {
      open: integer(counts.open),
      acknowledged: integer(counts.acknowledged),
      resolved: integer(counts.resolved),
    },
  }
}
export function parseAcknowledgement(value: unknown, id: number): OperationalAlert {
  const alert = parseAlert(object(value).alert)
  if (alert.id !== id || alert.state !== 'acknowledged')
    throw new Error(
      'The server did not confirm this acknowledgement. Refresh the alert list before retrying.',
    )
  return alert
}
export const alertStateLabel: Record<AlertFilter, string> = {
  all: 'All alerts',
  open: 'Needs attention',
  acknowledged: 'Acknowledged',
  resolved: 'Resolved',
}
export function alertCodeLabel(code: string): string {
  return code
    .replaceAll('_', ' ')
    .replaceAll('-', ' ')
    .replace(/^\w/, (letter) => letter.toUpperCase())
}
