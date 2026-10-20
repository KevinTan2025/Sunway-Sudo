<script setup lang="ts">
import { computed, ref } from 'vue'
import AppIcon from './AppIcon.vue'
import { applyTheme, nextTheme, readTheme, saveTheme, type ThemePreference } from './theme'

const labels: Record<ThemePreference, string> = {
  system: 'System',
  light: 'Light',
  dark: 'Dark',
}
const theme = ref<ThemePreference>(readTheme())
const icon = computed(() =>
  theme.value === 'light' ? 'sun' : theme.value === 'dark' ? 'moon' : 'monitor',
)
const label = computed(
  () => `Colour theme: ${labels[theme.value]}. Switch to ${labels[nextTheme(theme.value)]}.`,
)
function cycle() {
  theme.value = nextTheme(theme.value)
  applyTheme(theme.value)
  saveTheme(theme.value)
}
</script>

<template>
  <button type="button" class="theme-toggle" :aria-label="label" :title="label" @click="cycle">
    <AppIcon :name="icon" />
  </button>
</template>
