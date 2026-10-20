import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import FileBrowser from '../src/FileBrowser.vue'
import { directoryPath, parseBrowse, type BrowseDocument } from '../src/browse'

function listing(): BrowseDocument {
  return {
    path: '/debian/',
    parent: '/',
    kind: 'apt',
    observed_at: '2026-10-03T00:00:00Z',
    entries: [
      {
        name: 'zero.deb',
        type: 'file',
        href: '/debian/zero.deb',
        size_bytes: 0,
        size_label: null,
        modified_label: null,
      },
      {
        name: 'pool',
        type: 'directory',
        href: '/debian/pool/',
        size_bytes: null,
        size_label: null,
        modified_label: null,
      },
      {
        name: 'README',
        type: 'file',
        href: '/debian/README',
        size_bytes: null,
        size_label: '1.2K',
        modified_label: '2026-09-30 09:00',
      },
      {
        name: 'unknown.deb',
        type: 'file',
        href: '/debian/unknown.deb',
        size_bytes: null,
        size_label: null,
        modified_label: null,
      },
    ],
    total: 4,
    offset: 0,
    limit: 200,
    has_more: false,
    notice: 'Supported upstream entries. Files are cached on demand.',
  }
}
function response(data: unknown, status = 200) {
  return Promise.resolve({
    ok: status === 200,
    status,
    headers: new Headers({ 'content-type': 'application/json' }),
    json: async () => data,
  } as Response)
}
afterEach(() => {
  vi.unstubAllGlobals()
  vi.useRealTimers()
})

describe('directory browsing', () => {
  it('shows folders first, direct file links and supplied sizes without inventing dates', async () => {
    const fetch = vi.fn((_path: string, _options?: RequestInit) => response(listing()))
    vi.stubGlobal('fetch', fetch)
    const wrapper = mount(FileBrowser, { props: { path: '/debian/' } })
    try {
      expect(wrapper.get('[role="status"]').text()).toContain('Loading directory')
      await flushPromises()
      expect(fetch.mock.calls[0][0]).toBe('/api/v1/browse?path=%2Fdebian%2F&offset=0&limit=200')
      expect(fetch.mock.calls[0][1]).toMatchObject({
        credentials: 'same-origin',
        cache: 'no-store',
      })
      const links = wrapper.findAll('tbody th a')
      expect(links[0].attributes('href')).toBe('/files/')
      expect(links[1].attributes('href')).toBe('/debian/pool/')
      expect(
        wrapper.get('a[href="/debian/zero.deb"]').element.closest('tr')?.textContent,
      ).toContain('0 B')
      expect(
        wrapper.get('a[href="/debian/unknown.deb"]').element.closest('tr')?.textContent,
      ).toContain('Not provided')
      expect(wrapper.get('a[href="/debian/README"]').element.closest('tr')?.textContent).toContain(
        '1.2K',
      )
      expect(wrapper.text()).toContain('does not mean they are already stored locally')
      expect(wrapper.get('[aria-label="Directory entries"]').attributes('tabindex')).toBe('0')
      expect(wrapper.get('[aria-current="page"]').text()).toBe('debian')
      expect(
        wrapper.findAll('button').every((button) => button.attributes('disabled') !== undefined),
      ).toBe(true)
    } finally {
      wrapper.unmount()
    }
  })

  it('uses offset pagination without changing direct download addresses', async () => {
    const first = listing()
    first.entries = Array.from({ length: 200 }, (_, index) => ({
      name: `package${index}.deb`,
      type: 'file',
      href: `/debian/package${index}.deb`,
      size_bytes: null,
      size_label: null,
      modified_label: null,
    }))
    first.total = 201
    first.has_more = true
    const last = {
      ...first,
      offset: 200,
      has_more: false,
      entries: [{ ...first.entries[0], name: 'final.deb', href: '/debian/final.deb' }],
    }
    const fetch = vi
      .fn()
      .mockImplementationOnce(() => response(first))
      .mockImplementationOnce(() => response(last))
    vi.stubGlobal('fetch', fetch)
    const target = document.createElement('div')
    document.body.append(target)
    const wrapper = mount(FileBrowser, { props: { path: '/debian/' }, attachTo: target })
    try {
      await flushPromises()
      await wrapper.get('[aria-label="Directory pages"] button:last-child').trigger('click')
      await flushPromises()
      expect(fetch.mock.calls[1][0]).toContain('offset=200')
      expect(wrapper.text()).toContain('201–201 of 201 entries')
      expect(wrapper.find('a[href="/debian/final.deb"]').exists()).toBe(true)
      expect(
        wrapper.get('[aria-label="Directory pages"] button:last-child').attributes('disabled'),
      ).toBeDefined()
      expect(
        wrapper.get('[aria-label="Directory pages"] button:first-child').attributes('disabled'),
      ).toBeUndefined()
      expect(document.activeElement).toBe(wrapper.get('.directory-table').element)
    } finally {
      wrapper.unmount()
      target.remove()
    }
  })

  it('shows retryable source failures without injecting upstream response bodies or stale entries', async () => {
    const fetch = vi
      .fn()
      .mockImplementationOnce(() => response('<script>upstream internal error</script>', 502))
      .mockImplementationOnce(() => response(listing()))
    vi.stubGlobal('fetch', fetch)
    const wrapper = mount(FileBrowser, { props: { path: '/debian/' } })
    try {
      await flushPromises()
      expect(wrapper.get('[role="alert"]').text()).toContain('source is unavailable')
      expect(wrapper.find('table').exists()).toBe(false)
      expect(wrapper.text()).not.toContain('upstream internal error')
      await wrapper.get('button').trigger('click')
      await flushPromises()
      expect(wrapper.find('[role="alert"]').exists()).toBe(false)
      expect(wrapper.find('table').exists()).toBe(true)
    } finally {
      wrapper.unmount()
    }
  })

  it('renders text notices as text and limits ISO claims to verified publication', async () => {
    const data: BrowseDocument = {
      ...listing(),
      path: '/iso/',
      kind: 'iso',
      entries: [],
      total: 0,
      observed_at: null,
      notice: '<img src=x onerror=alert(1)> No verified images.',
    }
    vi.stubGlobal(
      'fetch',
      vi.fn(() => response(data)),
    )
    const wrapper = mount(FileBrowser, { props: { path: '/iso/' } })
    try {
      await flushPromises()
      expect(wrapper.text()).toContain('Only verified, currently published ISO files')
      expect(wrapper.text()).toContain('No published or supported entries')
      expect(wrapper.text()).toContain('Directory observed: Not provided')
      expect(wrapper.find('img').exists()).toBe(false)
    } finally {
      wrapper.unmount()
    }
  })

  it.each([401, 404, 503])(
    'keeps a failed HTTP %s directory visibly unavailable',
    async (status) => {
      vi.stubGlobal(
        'fetch',
        vi.fn(() => response({ detail: 'Do not render this server detail' }, status)),
      )
      const wrapper = mount(FileBrowser, { props: { path: '/debian/' } })
      try {
        await flushPromises()
        expect(wrapper.find('[role="alert"]').exists()).toBe(true)
        expect(wrapper.find('table').exists()).toBe(false)
        expect(wrapper.text()).not.toContain('Do not render this server detail')
        expect(wrapper.find('a[href="/files/"]').exists()).toBe(true)
      } finally {
        wrapper.unmount()
      }
    },
  )

  it('bounds a hanging request and offers retry after timeout', async () => {
    vi.useFakeTimers()
    const fetch = vi.fn(
      (_path: string, options: RequestInit) =>
        new Promise<Response>((_resolve, reject) => {
          options.signal?.addEventListener('abort', () =>
            reject(new DOMException('Aborted', 'AbortError')),
          )
        }),
    )
    vi.stubGlobal('fetch', fetch)
    const wrapper = mount(FileBrowser, { props: { path: '/debian/' } })
    try {
      await vi.advanceTimersByTimeAsync(15_000)
      await flushPromises()
      expect(wrapper.get('[role="alert"]').text()).toContain('timed out')
      expect(wrapper.get('button').text()).toBe('Try again')
      expect(fetch.mock.calls[0][1].signal?.aborted).toBe(true)
    } finally {
      wrapper.unmount()
    }
  })

  it('ignores an older directory response after navigation and cancels on unmount', async () => {
    let resolve!: (value: Response) => void
    const old = new Promise<Response>((done) => {
      resolve = done
    })
    const root: BrowseDocument = {
      ...listing(),
      path: '/',
      parent: null,
      kind: 'root',
      entries: [],
      total: 0,
    }
    const fetch = vi
      .fn()
      .mockReturnValueOnce(old)
      .mockImplementationOnce(() => response(root))
    vi.stubGlobal('fetch', fetch)
    const wrapper = mount(FileBrowser, { props: { path: '/debian/' } })
    try {
      await wrapper.setProps({ path: '/' })
      await flushPromises()
      resolve(await response(listing()))
      await flushPromises()
      expect(wrapper.text()).not.toContain('zero.deb')
      expect(wrapper.text()).toContain('0 entries')
      expect(fetch.mock.calls[0][1].signal.aborted).toBe(true)
    } finally {
      wrapper.unmount()
    }
    expect(fetch.mock.calls[1][1].signal.aborted).toBe(true)
  })

  it('filters only the loaded page without another request', async () => {
    const data = listing()
    data.entries = Array.from({ length: 12 }, (_, index) => ({
      name: `package-${index}.deb`,
      type: 'file' as const,
      href: `/debian/package-${index}.deb`,
      size_bytes: 1024,
      size_label: null,
      modified_label: null,
    }))
    data.total = 12
    const fetch = vi.fn(() => response(data))
    vi.stubGlobal('fetch', fetch)
    const wrapper = mount(FileBrowser, { props: { path: '/debian/' } })
    try {
      await flushPromises()
      await wrapper.get('#directory-filter').setValue('package-1')
      expect(wrapper.findAll('tbody th a').map((link) => link.text())).toEqual([
        'Parent directory',
        'package-1.deb (file)',
        'package-10.deb (file)',
        'package-11.deb (file)',
      ])
      expect(wrapper.text()).toContain('3 of 12 entries on this page match.')
      expect(wrapper.text()).toContain('1–12 of 12 entries')
      await wrapper.get('#directory-filter').setValue('missing')
      expect(wrapper.text()).toContain('No entries on this page match the filter.')
      expect(fetch).toHaveBeenCalledTimes(1)
    } finally {
      wrapper.unmount()
    }
  })

  it('presents root repositories as described entry points', async () => {
    const root: BrowseDocument = {
      ...listing(),
      path: '/',
      parent: null,
      kind: 'root',
      entries: [
        {
          name: 'iso',
          type: 'directory',
          href: '/iso/',
          size_bytes: null,
          size_label: null,
          modified_label: null,
        },
        {
          name: 'debian',
          type: 'directory',
          href: '/debian/',
          size_bytes: null,
          size_label: null,
          modified_label: null,
        },
      ],
      total: 2,
    }
    vi.stubGlobal(
      'fetch',
      vi.fn(() => response(root)),
    )
    const wrapper = mount(FileBrowser, { props: { path: '/' } })
    try {
      await flushPromises()
      const cards = wrapper.findAll('a.directory-card')
      expect(cards.map((card) => card.attributes('href'))).toEqual(['/debian/', '/iso/'])
      expect(cards[0].text()).toContain('Debian archive · cached on demand')
      expect(cards[1].text()).toContain('Verified installation images')
      expect(cards[0].get('.logo-tile img').attributes('src')).toContain('debian-linux')
      expect(cards[1].find('.logo-tile').exists()).toBe(false)
      expect(wrapper.find('table').exists()).toBe(false)
    } finally {
      wrapper.unmount()
    }
  })

  it.each([
    'https://other.invalid/file',
    '//other.invalid/file',
    '/api/v1/status',
    '/debian/../private',
    '/debian/%2e%2e/private',
    '/debian/zero.deb?token=secret',
  ])('rejects an unsafe or unrelated href: %s', (href) => {
    const data = listing()
    data.entries[0].href = href
    expect(() => parseBrowse(data)).toThrow('invalid')
  })

  it('rejects forged parents, missing size metadata and mismatched pagination', () => {
    const parent = listing()
    parent.parent = '/iso/'
    expect(() => parseBrowse(parent)).toThrow('invalid')
    const missing = listing()
    delete (missing.entries[0] as Partial<(typeof missing.entries)[0]>).size_bytes
    expect(() => parseBrowse(missing)).toThrow('invalid')
    const paging = listing()
    paging.has_more = true
    expect(() => parseBrowse(paging)).toThrow('invalid')
  })

  it('accepts DEP11 retina icon filenames without permitting at signs in directories', () => {
    const data = listing()
    data.entries[0] = {
      ...data.entries[0],
      name: 'icons-64x64@2.tar.gz',
      href: '/debian/icons-64x64@2.tar.gz',
    }
    expect(parseBrowse(data).entries[0].href).toBe('/debian/icons-64x64@2.tar.gz')
    data.entries[0].type = 'directory'
    data.entries[0].href += '/'
    expect(() => parseBrowse(data)).toThrow('invalid')
    expect(directoryPath('/debian/folder@2/')).toBeNull()
  })

  it('maps only supported directory URL paths, without treating files as app routes', () => {
    expect(directoryPath('/files/')).toBe('/')
    for (const path of [
      '/debian/',
      '/ubuntu/pool/main/',
      '/ubuntu-security/',
      '/debian-security/',
      '/iso/releases/',
    ])
      expect(directoryPath(path)).toBe(path)
    for (const path of [
      '/',
      '/private/',
      '/debian/hello.deb',
      '/debian/../',
      '/iso/%2e%2e/',
      '//debian/',
    ])
      expect(directoryPath(path)).toBeNull()
  })
})
