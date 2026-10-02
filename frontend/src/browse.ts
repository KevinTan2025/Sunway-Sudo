export interface BrowseEntry {
  name: string
  type: 'directory' | 'file'
  href: string
  size_bytes: number | null
  size_label: string | null
  modified_label: string | null
}
export interface BrowseDocument {
  path: string
  parent: string | null
  kind: 'root' | 'apt' | 'iso'
  observed_at: string | null
  entries: BrowseEntry[]
  total: number
  offset: number
  limit: number
  has_more: boolean
  notice: string
}

const invalid = (): never => {
  throw new Error('The directory response is invalid.')
}
const object = (value: unknown): Record<string, unknown> =>
  value && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : invalid()
const count = (value: unknown): number =>
  typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : invalid()
const label = (value: unknown, maximum: number): string =>
  typeof value === 'string' && value.length <= maximum && !/[\x00-\x1f\x7f]/.test(value)
    ? value
    : invalid()
const nullableLabel = (value: unknown, maximum: number): string | null =>
  value === null ? null : label(value, maximum)

export function isBrowsePath(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length <= 2048 &&
    (value === '/' ||
      (/^\/(?:ubuntu|ubuntu-security|debian|debian-security|iso)\/(?:[A-Za-z0-9.+:~_-]+\/)*$/.test(
        value,
      ) &&
        !value.split('/').some((part) => part === '.' || part === '..')))
  )
}
export function directoryPath(pathname: string): string | null {
  if (pathname === '/files/') return '/'
  return pathname !== '/' && isBrowsePath(pathname) ? pathname : null
}
export const directoryHref = (path: string): string => (path === '/' ? '/files/' : path)
export function parentPath(path: string): string | null {
  if (path === '/') return null
  return path.slice(0, path.slice(0, -1).lastIndexOf('/') + 1)
}
export function parseBrowse(input: unknown): BrowseDocument {
  const row = object(input)
  if (!isBrowsePath(row.path) || row.parent !== parentPath(row.path)) return invalid()
  const expectedKind = row.path === '/' ? 'root' : row.path.startsWith('/iso/') ? 'iso' : 'apt'
  if (row.kind !== expectedKind) return invalid()
  if (!Array.isArray(row.entries) || row.entries.length > 200) return invalid()
  const path = row.path
  const entries = row.entries.map((value) => {
    const entry = object(value)
    const name = label(entry.name, 255)
    if (!/^[A-Za-z0-9.+:@~_-]+$/.test(name) || name === '.' || name === '..') return invalid()
    if (entry.type !== 'directory' && entry.type !== 'file') return invalid()
    if (entry.href !== path + name + (entry.type === 'directory' ? '/' : '')) return invalid()
    if (entry.type === 'directory' && !isBrowsePath(entry.href)) return invalid()
    if (row.kind === 'root' && entry.type !== 'directory') return invalid()
    return {
      name,
      type: entry.type,
      href: entry.href as string,
      size_bytes: entry.size_bytes === null ? null : count(entry.size_bytes),
      size_label: nullableLabel(entry.size_label, 80),
      modified_label: nullableLabel(entry.modified_label, 100),
    } as BrowseEntry
  })
  if (new Set(entries.map((entry) => entry.name)).size !== entries.length) return invalid()
  const total = count(row.total),
    offset = count(row.offset),
    limit = count(row.limit)
  if (
    limit < 1 ||
    limit > 200 ||
    entries.length > limit ||
    entries.length > total ||
    typeof row.has_more !== 'boolean' ||
    row.has_more !== offset + entries.length < total
  )
    return invalid()
  const observed = row.observed_at
  if (
    observed !== null &&
    (typeof observed !== 'string' ||
      !/(Z|\+00:00)$/.test(observed) ||
      !Number.isFinite(Date.parse(observed)))
  )
    return invalid()
  return {
    path,
    parent: row.parent as string | null,
    kind: expectedKind,
    observed_at: observed as string | null,
    entries,
    total,
    offset,
    limit,
    has_more: row.has_more,
    notice: label(row.notice, 2048),
  }
}
