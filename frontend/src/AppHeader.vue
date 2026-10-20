<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import BrandMark from './BrandMark.vue'
import ThemeToggle from './ThemeToggle.vue'

const props = defineProps<{
  page: 'overview' | 'files' | 'alerts'
  environmentLabel: string
  environment: string | null
  status?: { tone: string; label: string } | null
}>()

const sections = [
  { id: 'status', label: 'Status' },
  { id: 'how', label: 'How it works' },
  { id: 'releases', label: 'ISO images' },
  { id: 'packages', label: 'APT packages' },
  { id: 'history', label: 'Metrics' },
]
const active = ref('')
let observer: IntersectionObserver | undefined
onMounted(() => {
  if (props.page !== 'overview' || !('IntersectionObserver' in window)) return
  observer = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) if (entry.isIntersecting) active.value = entry.target.id
    },
    { rootMargin: '-40% 0px -55% 0px' },
  )
  for (const section of sections) {
    const element = document.getElementById(section.id)
    if (element) observer.observe(element)
  }
})
onUnmounted(() => observer?.disconnect())
</script>

<template>
  <header class="site-header">
    <div class="header-inner page">
      <a class="brand" href="/" aria-label="SUDO home"
        ><BrandMark /><span class="brand-name"
          >SUDO<span class="brand-subtitle">Open source distribution</span></span
        ></a
      >
      <nav class="site-nav" aria-label="Main navigation">
        <a
          v-for="section in sections"
          :key="section.id"
          :href="`/#${section.id}`"
          :class="{ 'is-active': active === section.id }"
          >{{ section.label }}</a
        ><a href="/files/" :class="{ 'is-active': page === 'files' }">Files</a
        ><a href="/alerts/" :aria-current="page === 'alerts' ? 'page' : undefined">Alerts</a>
      </nav>
      <div class="header-tools">
        <span v-if="status" class="state-badge header-status" :class="`tone-${status.tone}`"
          ><span class="state-dot" aria-hidden="true"></span>{{ status.label }}</span
        >
        <span
          class="environment-badge"
          :class="environment === 'development' ? 'environment-development' : undefined"
          ><span aria-hidden="true"></span>{{ environmentLabel }}</span
        >
        <ThemeToggle />
      </div>
    </div>
  </header>
</template>
