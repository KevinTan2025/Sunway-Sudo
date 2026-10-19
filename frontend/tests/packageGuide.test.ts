import { describe, expect, it, vi } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { packageGuide } from '../src/packageGuide'
import PackageGuide from '../src/PackageGuide.vue'
import type { PackageEntry } from '../src/status'

const entry = (id = 'debian-13-amd64'): PackageEntry => ({
  id,
  name: 'Debian',
  version: '13',
  architecture: 'amd64',
  health: 'available',
  base_url: 'https://dev.sudo.kevin.moe/debian/',
  description: null,
  last_check: null,
})

describe('client configuration boundary', () => {
  it('creates public production sources only for its reviewed origin without an auth file', async () => {
    const production = { ...entry(), base_url: 'https://sudo.kevin.moe/debian/' }
    const guide = packageGuide(production, false, 'production')!
    expect(guide.sources).toContain('URIs: https://sudo.kevin.moe/debian/')
    expect(guide.sources).toContain('URIs: https://sudo.kevin.moe/debian-security/')
    expect(guide.authentication).toBeNull()
    expect(guide.sourceFile).toBe('sudo.sources')
    expect(packageGuide(entry(), false, 'production')).toBeNull()
    expect(packageGuide(production, false, 'development')).toBeNull()
    const wrapper = mount(PackageGuide, {
      props: { packages: [production], stale: false, environment: 'production' },
    })
    await wrapper.get('select').setValue(production.id)
    expect(wrapper.find('#apt-auth').exists()).toBe(false)
    expect(wrapper.text()).toContain('No APT authentication file is required')
    expect(wrapper.text()).not.toContain('YOUR_PASSWORD')
    expect(wrapper.text()).toContain('/etc/apt/sources.list.d/sudo.sources')
    wrapper.unmount()
  })
  it.each([
    ['ubuntu-22.04-amd64', 'ubuntu', 'jammy'],
    ['ubuntu-24.04-amd64', 'ubuntu', 'noble'],
    ['ubuntu-26.04-amd64', 'ubuntu', 'resolute'],
    ['debian-11-amd64', 'debian', 'bullseye'],
    ['debian-12-amd64', 'debian', 'bookworm'],
    ['debian-13-amd64', 'debian', 'trixie'],
  ])('keeps %s updates, security and the official keyring separate', (id, family, suite) => {
    const guide = packageGuide({ ...entry(id), base_url: `https://dev.sudo.kevin.moe/${family}/` })!
    expect(guide.sources).toContain(`Suites: ${suite} ${suite}-updates`)
    expect(guide.sources).toContain(
      `URIs: https://dev.sudo.kevin.moe/${family}-security/\nSuites: ${suite}-security`,
    )
    expect(guide.sources.match(/Signed-By:/g)).toHaveLength(2)
    expect(guide.sources).toContain(`${family}-archive-keyring.gpg`)
    expect(guide.sources).not.toMatch(/Trusted:|Check-Valid-Until:|Allow-Insecure:/)
    expect(guide.authentication).toContain(
      `https://dev.sudo.kevin.moe/${family}-security/ login YOUR_USERNAME password YOUR_PASSWORD`,
    )
  })

  it('rejects unavailable, stale, unsupported or injected configuration', () => {
    expect(packageGuide(entry(), true)).toBeNull()
    for (const health of ['unknown', 'unavailable', 'not_configured'])
      expect(packageGuide({ ...entry(), health })).toBeNull()
    expect(packageGuide({ ...entry(), architecture: 'arm64' })).toBeNull()
    expect(packageGuide(entry('debian-99-amd64'))).toBeNull()
    for (const base_url of [
      'http://dev.sudo.kevin.moe/debian/',
      'https://example.org/debian/',
      'https://u:p@dev.sudo.kevin.moe/debian/',
      'https://dev.sudo.kevin.moe/debian/?x',
      'https://dev.sudo.kevin.moe/debian/\nTrusted: yes',
    ]) {
      expect(packageGuide({ ...entry(), base_url })).toBeNull()
    }
  })

  it('shows the legacy support warning and withdraws instructions when storage or reporting fails', async () => {
    const wrapper = mount(PackageGuide, {
      props: { packages: [{ ...entry('debian-11-amd64'), health: 'degraded' }], stale: false },
    })
    await wrapper.get('select').setValue('debian-11-amd64')
    expect(wrapper.text()).toContain('LTS ended on 31 August 2026')
    expect(wrapper.text()).toContain('This route is degraded')
    await wrapper.setProps({
      packages: [{ ...entry('debian-11-amd64'), health: 'unavailable', base_url: null }],
    })
    expect(wrapper.find('textarea').exists()).toBe(false)
    expect(wrapper.text()).toContain('Keep or restore your original upstream sources')
    await wrapper.setProps({ stale: true })
    expect(wrapper.text()).toContain('A fresh service report is required')
    wrapper.unmount()
  })

  it('copies sources and provides a readable fallback when clipboard access is denied', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined)
    vi.stubGlobal('navigator', { clipboard: { writeText } })
    const wrapper = mount(PackageGuide, { props: { packages: [entry()], stale: false } })
    try {
      await wrapper.get('select').setValue('debian-13-amd64')
      await wrapper.get('button').trigger('click')
      await flushPromises()
      expect(writeText).toHaveBeenCalledWith(packageGuide(entry())!.sources)
      expect(wrapper.get('[role="status"]').text()).toContain('Sources copied')
      writeText.mockRejectedValue(new Error('Denied'))
      await wrapper.get('button').trigger('click')
      await flushPromises()
      expect(wrapper.get('[role="status"]').text()).toContain('Select and copy')
      expect(wrapper.get('#apt-sources').attributes()).toHaveProperty('readonly')
    } finally {
      wrapper.unmount()
      vi.unstubAllGlobals()
    }
  })
})
