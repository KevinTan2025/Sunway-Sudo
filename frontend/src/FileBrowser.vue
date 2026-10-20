<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, watch } from 'vue'
import AppIcon from './AppIcon.vue'
import DistroLogo from './DistroLogo.vue'
import {
  directoryHref,
  parentPath,
  parseBrowse,
  type BrowseDocument,
  type BrowseEntry,
} from './browse'
import { formatBytes, formatTime } from './status'

const props = defineProps<{ path: string }>()
const listing = ref<BrowseDocument | null>(null)
const loading = ref(false)
const error = ref('')
const offset = ref(0)
const filter = ref('')
const table = ref<HTMLElement | null>(null)
let controller: AbortController | undefined
let generation = 0
const crumbs = computed(() => {
  let path = '/'
  return [
    { name: 'Files', href: '/files/' },
    ...props.path
      .split('/')
      .filter(Boolean)
      .map((name) => {
        path += name + '/'
        return { name, href: path }
      }),
  ]
})
const parent = computed(() => parentPath(props.path))
const compareNames = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0)
const entries = computed(() =>
  [...(listing.value?.entries ?? [])].sort(
    (a, b) =>
      Number(b.type === 'directory') - Number(a.type === 'directory') ||
      compareNames(a.name.toLowerCase(), b.name.toLowerCase()) ||
      compareNames(a.name, b.name),
  ),
)
// The filter only narrows the page already loaded; it never queries the server.
const shown = computed(() => {
  const query = filter.value.trim().toLowerCase()
  return query
    ? entries.value.filter((entry) => entry.name.toLowerCase().includes(query))
    : entries.value
})
const rootDescriptions: Record<string, string> = {
  debian: 'Debian archive · cached on demand',
  'debian-security': 'Debian security updates · cached on demand',
  ubuntu: 'Ubuntu archive · cached on demand',
  'ubuntu-security': 'Ubuntu security updates · cached on demand',
  iso: 'Verified installation images',
}
function size(entry: BrowseEntry): string {
  if (entry.type === 'directory') return '—'
  return entry.size_bytes !== null
    ? formatBytes(entry.size_bytes)
    : entry.size_label || 'Not provided'
}
async function load(nextOffset = offset.value) {
  const shouldFocus = generation > 0
  controller?.abort()
  controller = new AbortController()
  const signal = controller.signal,
    token = ++generation
  const timeout = window.setTimeout(
    () => controller?.signal === signal && controller.abort(),
    15_000,
  )
  offset.value = nextOffset
  filter.value = ''
  listing.value = null
  loading.value = true
  error.value = ''
  try {
    const query = new URLSearchParams({
      path: props.path,
      offset: String(nextOffset),
      limit: '200',
    })
    const response = await fetch(`/api/v1/browse?${query}`, {
      signal,
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { Accept: 'application/json' },
    })
    if (!response.ok) {
      if (response.status === 401 || response.status === 403)
        throw new Error('Directory access requires sign-in for this environment.')
      if (response.status === 404 || response.status === 400)
        throw new Error('This directory is not available in the supported catalog.')
      throw new Error('The directory source is unavailable. Try again shortly.')
    }
    if (!response.headers.get('content-type')?.includes('application/json'))
      throw new Error('The directory response is invalid.')
    const data = parseBrowse(await response.json())
    if (data.path !== props.path || data.offset !== nextOffset || data.limit !== 200)
      throw new Error('The directory response does not match this page.')
    if (token === generation) {
      listing.value = data
      if (shouldFocus) {
        await nextTick()
        if (token === generation) table.value?.focus({ preventScroll: true })
      }
    }
  } catch (failure) {
    if (token === generation)
      error.value = signal.aborted
        ? 'The directory request timed out. Try again.'
        : failure instanceof Error
          ? failure.message
          : 'The directory could not be loaded.'
  } finally {
    window.clearTimeout(timeout)
    if (token === generation) loading.value = false
  }
}
watch(
  () => props.path,
  () => load(0),
  { immediate: true },
)
onUnmounted(() => {
  generation++
  controller?.abort()
})
</script>

<template>
  <section class="file-browser page" aria-labelledby="directory-title" :aria-busy="loading">
    <nav class="directory-breadcrumbs" aria-label="Directory breadcrumbs">
      <ol>
        <li v-for="(crumb, index) in crumbs" :key="crumb.href">
          <a :href="crumb.href" :aria-current="index === crumbs.length - 1 ? 'page' : undefined"
            ><AppIcon v-if="index === 0" name="folder" />{{ crumb.name }}</a
          >
        </li>
      </ol>
    </nav>
    <div class="directory-heading">
      <div>
        <p class="eyebrow">Mirror files</p>
        <h1 id="directory-title">
          Index of <span>{{ path }}</span>
        </h1>
      </div>
      <a href="/" class="button button-secondary button-small">Service overview</a>
    </div>
    <p class="directory-scope">
      <AppIcon :name="path.startsWith('/iso/') ? 'shield' : 'info'" /><span
        ><template v-if="path.startsWith('/iso/')"
          >Only verified, currently published ISO files are listed. Staging files are never
          browsable.</template
        ><template v-else-if="path !== '/'"
          >Supported upstream directory entries are shown here. Package files are cached on demand;
          a listing does not mean they are already stored locally. Keep APT signature verification
          enabled.</template
        ><template v-else
          >Browse supported package repositories and verified ISO publications. APT content is
          cached on demand.</template
        ></span
      >
    </p>
    <div v-if="loading" class="directory-loading">
      <p role="status" class="directory-feedback">
        Loading directory… <span>Large upstream directories can take a few seconds.</span>
      </p>
      <div class="table-wrap" aria-hidden="true">
        <div v-for="index in 6" :key="index" class="skeleton-row">
          <span class="skeleton"></span><span class="skeleton"></span><span class="skeleton"></span>
        </div>
      </div>
    </div>
    <div v-else-if="error" role="alert" class="notice notice-error">
      <p>{{ error }}</p>
      <button class="text-button" @click="load()">Try again</button>
    </div>
    <template v-if="listing">
      <p class="directory-notice">{{ listing.notice }}</p>
      <div v-if="listing.entries.length > 8" class="directory-tools">
        <label class="field directory-filter" for="directory-filter"
          >Filter this page
          <span class="filter-input"
            ><AppIcon name="search" /><input
              id="directory-filter"
              v-model="filter"
              class="input"
              type="search"
              autocomplete="off"
              spellcheck="false"
              placeholder="Name contains…"
          /></span>
        </label>
        <p v-if="filter.trim()" class="muted" aria-live="polite">
          {{ shown.length }} of {{ entries.length }} entries on this page match.
        </p>
      </div>
      <div
        v-if="path === '/'"
        ref="table"
        class="directory-cards directory-table"
        tabindex="0"
        role="region"
        aria-label="Directory entries"
      >
        <a
          v-for="entry in shown"
          :key="entry.href"
          class="directory-card card card-interactive"
          :href="entry.href"
          ><DistroLogo
            v-if="/^(debian|ubuntu)(-security)?$/.test(entry.name)"
            :name="entry.name" /><span v-else class="directory-card-icon"
            ><AppIcon :name="entry.name === 'iso' ? 'disc' : 'folder'" /></span
          ><span class="directory-card-text"
            ><strong>{{ entry.name }}/</strong
            ><span v-if="rootDescriptions[entry.name]">{{
              rootDescriptions[entry.name]
            }}</span></span
          ><AppIcon name="arrow"
        /></a>
        <p v-if="!shown.length" class="directory-empty card">
          {{
            listing.total
              ? 'No entries on this page.'
              : 'No published or supported entries in this directory.'
          }}
        </p>
      </div>
      <div
        v-else
        ref="table"
        class="table-wrap directory-table"
        tabindex="0"
        role="region"
        aria-label="Directory entries"
      >
        <table>
          <caption class="sr-only">
            Files in
            {{
              path
            }}
          </caption>
          <thead>
            <tr>
              <th scope="col">Name</th>
              <th scope="col">Size</th>
              <th scope="col">Last modified</th>
            </tr>
          </thead>
          <tbody>
            <tr v-if="parent !== null" class="directory-parent">
              <th scope="row">
                <a :href="directoryHref(parent)"
                  ><span class="entry-kind"><AppIcon name="up" /></span>Parent directory</a
                >
              </th>
              <td data-label="Size">—</td>
              <td data-label="Modified">—</td>
            </tr>
            <tr v-for="entry in shown" :key="entry.href">
              <th scope="row">
                <a :href="entry.href"
                  ><span class="entry-kind" :class="`entry-${entry.type}`"
                    ><AppIcon :name="entry.type === 'directory' ? 'folder' : 'file'" /></span
                  >{{ entry.name }}{{ entry.type === 'directory' ? '/' : ''
                  }}<span class="sr-only"> ({{ entry.type }})</span></a
                >
              </th>
              <td
                data-label="Size"
                class="tabular"
                :title="
                  entry.size_bytes !== null
                    ? `${entry.size_bytes.toLocaleString('en')} bytes`
                    : undefined
                "
              >
                {{ size(entry) }}
              </td>
              <td data-label="Modified" class="tabular">
                {{ entry.modified_label || 'Not provided' }}
              </td>
            </tr>
            <tr v-if="!shown.length">
              <td colspan="3" class="directory-empty">
                {{
                  filter.trim()
                    ? 'No entries on this page match the filter.'
                    : listing.total
                      ? 'No entries on this page.'
                      : 'No published or supported entries in this directory.'
                }}
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <div class="directory-pagination">
        <p role="status">
          {{
            listing.entries.length
              ? `${listing.offset + 1}–${listing.offset + listing.entries.length} of ${listing.total} entries`
              : listing.total
                ? `No entries on this page (${listing.total} total).`
                : '0 entries'
          }}
        </p>
        <nav aria-label="Directory pages">
          <button
            class="button button-secondary button-small"
            :disabled="loading || listing.offset === 0"
            @click="load(Math.max(0, listing.offset - listing.limit))"
          >
            Previous page</button
          ><button
            class="button button-secondary button-small"
            :disabled="loading || !listing.has_more"
            @click="load(listing.offset + listing.limit)"
          >
            Next page
          </button>
        </nav>
      </div>
      <p class="directory-observed">
        Directory observed:
        {{ listing.observed_at ? formatTime(listing.observed_at) : 'Not provided' }}. Sizes and
        dates are shown only when supplied by the source.
      </p>
    </template>
    <p v-if="parent !== null && !listing" class="directory-back">
      <a :href="directoryHref(parent)"><AppIcon name="up" />Parent directory</a>
    </p>
  </section>
</template>
