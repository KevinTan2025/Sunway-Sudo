import type { PackageEntry } from './status'
import { publicOrigins, type Environment } from './environment'

const releases: Record<string, { family: 'ubuntu' | 'debian'; suite: string }> = {
  'ubuntu-22.04-amd64': { family: 'ubuntu', suite: 'jammy' },
  'ubuntu-24.04-amd64': { family: 'ubuntu', suite: 'noble' },
  'ubuntu-26.04-amd64': { family: 'ubuntu', suite: 'resolute' },
  'debian-11-amd64': { family: 'debian', suite: 'bullseye' },
  'debian-12-amd64': { family: 'debian', suite: 'bookworm' },
  'debian-13-amd64': { family: 'debian', suite: 'trixie' },
}

export function releaseSuite(id: string): string | null {
  return releases[id]?.suite ?? null
}

export function packageGuide(
  entry: PackageEntry | undefined,
  stale = false,
  environment: Environment = 'development',
) {
  if (
    !entry ||
    stale ||
    entry.architecture !== 'amd64' ||
    !['available', 'degraded'].includes(entry.health)
  )
    return null
  const release = releases[entry.id]
  if (!release || !entry.base_url) return null
  // Never derive client configuration from an arbitrary API-supplied origin.
  const origin = publicOrigins[environment]
  if (!origin) return null
  const base = `${origin}/${release.family}`
  if (![base, base + '/'].includes(entry.base_url)) return null
  const stanza = (uri: string, suites: string) =>
    [
      'Types: deb',
      `URIs: ${uri}`,
      `Suites: ${suites}`,
      'Components: main',
      'Architectures: amd64',
      `Signed-By: /usr/share/keyrings/${release.family}-archive-keyring.gpg`,
    ].join('\n')
  return {
    suite: release.suite,
    sources: `${stanza(base + '/', `${release.suite} ${release.suite}-updates`)}\n\n${stanza(base + '-security/', release.suite + '-security')}\n`,
    authentication:
      environment === 'development'
        ? `machine ${origin}/${release.family}/ login YOUR_USERNAME password YOUR_PASSWORD\nmachine ${origin}/${release.family}-security/ login YOUR_USERNAME password YOUR_PASSWORD\n`
        : null,
    sourceFile: environment === 'production' ? 'sudo.sources' : 'sudo-dev.sources',
    components:
      release.family === 'ubuntu'
        ? 'main restricted universe multiverse'
        : entry.id === 'debian-11-amd64'
          ? 'main contrib non-free'
          : 'main contrib non-free non-free-firmware',
    endedLts: entry.id === 'debian-11-amd64',
    degraded: entry.health === 'degraded',
  }
}
