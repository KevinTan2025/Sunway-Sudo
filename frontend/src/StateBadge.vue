<script setup lang="ts">
import { stateInfo } from './status'
defineProps<{ value?: string }>()
</script>
<template>
  <span class="state-badge" :class="`tone-${stateInfo(value).tone}`"
    ><span class="state-dot" aria-hidden="true"></span>{{ stateInfo(value).label }}</span
  >
</template>
