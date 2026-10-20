<script setup lang="ts">
import BrandMark from './BrandMark.vue'

defineProps<{ environmentLabel: string }>()
</script>

<template>
  <footer class="site-footer">
    <div class="footer-inner page">
      <a class="footer-brand" href="/"><BrandMark />SUDO</a>
      <p>
        A student-operated mirror project for university network environments.<br />{{
          environmentLabel
        }}
        service · Best effort · No SLA<br /><a
          href="https://github.com/KevinTan2025/Sunway-Sudo/issues"
          rel="noopener noreferrer"
          >Report an issue or abuse</a
        >
        · Project access required · <a href="/third-party-notices.txt">Dependency notices</a>
      </p>
      <p class="footer-note">
        This is not an official university mirror.<br />
        <slot />
      </p>
    </div>
  </footer>
</template>
