<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import type { PackageEntry } from './status'
import { packageGuide } from './packageGuide'
import type { Environment } from './environment'

const props = withDefaults(
  defineProps<{ packages: PackageEntry[]; stale: boolean; environment?: Environment }>(),
  { environment: 'development' },
)
const selected = ref('')
const copyStatus = ref('')
const selectedPackage = computed(() => props.packages.find((item) => item.id === selected.value))
const guide = computed(() => packageGuide(selectedPackage.value, props.stale, props.environment))
watch([selected, guide], () => {
  copyStatus.value = ''
})
async function copySources() {
  const current = guide.value
  if (!current) return
  try {
    await navigator.clipboard.writeText(current.sources)
    copyStatus.value = 'Sources copied. Review them before changing your client.'
  } catch {
    copyStatus.value = 'Clipboard unavailable. Select and copy the sources text below.'
  }
}
</script>

<template>
  <details class="package-guide">
    <summary>APT client setup</summary>
    <p>
      Use a disposable amd64 client running the selected release. Save its current APT sources
      before editing. Do not mix distributions or release suites.
    </p>
    <label for="apt-release">Client distribution and release</label>
    <select id="apt-release" v-model="selected">
      <option value="">Select your client release</option>
      <option
        v-for="entry in packages"
        :key="entry.id"
        :value="entry.id"
        :disabled="!packageGuide(entry, stale, environment)"
      >
        {{ entry.name }} {{ entry.version }} (amd64){{
          packageGuide(entry, stale, environment) ? '' : ' — unavailable'
        }}
      </option>
    </select>
    <p v-if="stale" role="status">
      A fresh service report is required before preparing client configuration.
    </p>
    <p v-else-if="selected && !guide" role="status">
      This route is unavailable. Keep or restore your original upstream sources.
    </p>
    <template v-if="guide">
      <p v-if="guide.endedLts" class="guide-warning">
        Debian 11 LTS ended on 31 August 2026. Available archive files do not imply ongoing security
        support.
        <a href="https://www.debian.org/News/2026/20260831" rel="noopener noreferrer"
          >Debian support announcement</a
        >.
      </p>
      <p v-if="guide.degraded" class="guide-warning">
        This route is degraded. Read its status above before using it; prefer your original upstream
        while metadata is stale.
      </p>
      <ol>
        <li>
          Review this minimal <code>main</code> example for <strong>{{ guide.suite }}</strong
          >. Retain the components you already use: <code>{{ guide.components }}</code
          >. Keep the distribution's installed archive keyring and default signature and expiry
          checks.
        </li>
        <li>
          Update your matching <code>.sources</code> entries, or save the reviewed example as
          <code>/etc/apt/sources.list.d/{{ guide.sourceFile }}</code> and disable only duplicate
          entries for the same suites. Preserve unrelated repositories and your backup.
        </li>
      </ol>
      <div class="guide-copy">
        <label for="apt-sources">Reviewed source template</label
        ><button type="button" @click="copySources">Copy sources</button>
      </div>
      <textarea id="apt-sources" :value="guide.sources" readonly spellcheck="false" rows="15" />
      <p class="copy-status" role="status" aria-live="polite">{{ copyStatus }}</p>
      <template v-if="guide.authentication">
        <p>
          This development site requires login. Create
          <code>/etc/apt/auth.conf.d/sudo-dev.conf</code> owned by root with mode <code>0600</code>,
          then replace both placeholders with your development credentials. Keep credentials out of
          source URLs and shared logs.
        </p>
        <label for="apt-auth">Authentication template — placeholders only</label>
        <textarea
          id="apt-auth"
          :value="guide.authentication"
          readonly
          spellcheck="false"
          rows="4"
        />
      </template>
      <p v-else>Production package downloads are public. No APT authentication file is required.</p>
      <p>
        Run <code>sudo apt update</code> and check that metadata verification succeeds before
        installing anything. If the mirror fails, restore your original sources, remove the mirror
        entries<span v-if="guide.authentication"> and auth file</span>, and run the update again.
        Never work around a signature or expiry error by disabling verification.
      </p>
      <p v-if="guide.authentication">
        <a
          href="https://manpages.debian.org/bookworm/apt/apt_auth.conf.5.en.html"
          rel="noopener noreferrer"
          >APT authentication reference</a
        >
      </p>
    </template>
  </details>
</template>
