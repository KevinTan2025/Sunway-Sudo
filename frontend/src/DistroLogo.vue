<script setup lang="ts">
import { computed } from 'vue'
import debianLogo from './assets/vendor/dashboard-icons/debian-linux.svg'
import ubuntuLogo from './assets/vendor/dashboard-icons/ubuntu-linux.svg'

// Distribution logos identify the mirrored projects; see the vendored manifest for attribution.
const logos: Record<string, string> = { debian: debianLogo, ubuntu: ubuntuLogo }
const props = withDefaults(defineProps<{ name: string; size?: 'small' | 'medium' }>(), {
  size: 'medium',
})
const src = computed(() => logos[props.name.toLowerCase().replace(/-security$/, '')] ?? null)
</script>

<template>
  <span class="logo-tile" :class="`logo-${size}`" aria-hidden="true"
    ><img v-if="src" :src="src" alt="" decoding="async" /><span v-else>{{
      name.charAt(0).toUpperCase()
    }}</span></span
  >
</template>
