<script setup lang="ts">
import AppIcon from './AppIcon.vue'
import BrandMark from './BrandMark.vue'
import DistroLogo from './DistroLogo.vue'

defineProps<{ host: string }>()
</script>

<template>
  <section id="how" class="section how-section" aria-labelledby="how-title">
    <div class="section-heading">
      <div>
        <p class="eyebrow">02 / How it works</p>
        <h2 id="how-title">One nearby entry point, two delivery paths</h2>
        <p>
          Requests stay on the local network path where possible. Packages are cached when someone
          needs them; installation images are checked before anyone can download them.
        </p>
      </div>
    </div>
    <figure class="flow-figure card">
      <ol class="flow" aria-label="How a request reaches SUDO and the official upstream">
        <li class="flow-node">
          <span class="flow-icon"><AppIcon name="globe" /></span>
          <strong>Your machine</strong>
          <span>APT, a browser or curl</span>
        </li>
        <li class="flow-link" aria-hidden="true"><span>HTTPS</span></li>
        <li class="flow-node flow-node-sudo">
          <span class="flow-icon"><BrandMark /></span>
          <strong>SUDO</strong>
          <span>{{ host }}</span>
        </li>
        <li class="flow-link" aria-hidden="true"><span></span></li>
        <li class="flow-branches">
          <ol>
            <li class="flow-node">
              <span class="flow-icon"><AppIcon name="box" /></span>
              <strong>APT cache</strong>
              <span>Fetches a package on its first request, then serves it locally</span>
            </li>
            <li class="flow-node">
              <span class="flow-icon"><AppIcon name="shield" /></span>
              <strong>Verified ISO store</strong>
              <span>Publishes an image only after its signed checksum matches</span>
            </li>
          </ol>
        </li>
        <li class="flow-link flow-link-reverse" aria-hidden="true">
          <span>on demand · hourly check</span>
        </li>
        <li class="flow-node">
          <span class="flow-logos"
            ><DistroLogo name="ubuntu" size="small" /><DistroLogo name="debian" size="small"
          /></span>
          <strong>Official upstream</strong>
          <span>Ubuntu and Debian archives</span>
        </li>
      </ol>
      <figcaption>
        APT clients still verify each distribution’s own signatures; SUDO never re-signs packages.
      </figcaption>
    </figure>
    <ul class="principles" aria-label="Design principles">
      <li class="principle">
        <AppIcon name="layers" />
        <h3>Cached on demand</h3>
        <p>
          Only requested packages are fetched and stored. A healthy cache does not mean the whole
          archive is held locally.
        </p>
      </li>
      <li class="principle">
        <AppIcon name="shield" />
        <h3>Verified before publication</h3>
        <p>
          New images are checked against the distribution’s signed checksums. A failed candidate
          never replaces the previous verified image.
        </p>
      </li>
      <li class="principle">
        <AppIcon name="activity" />
        <h3>Honest status</h3>
        <p>
          States come from live service checks. Anything that was not measured is shown as unknown,
          never as zero or healthy.
        </p>
      </li>
    </ul>
  </section>
</template>
