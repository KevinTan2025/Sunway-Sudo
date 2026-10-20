<script setup lang="ts">
import { computed } from 'vue'
import { formatTime } from './status'
import { relativeTime } from './time'
import { useNow } from './useNow'

const props = defineProps<{ value?: string | null }>()
const now = useNow()
const valid = computed(() => !!props.value && Number.isFinite(Date.parse(props.value)))
</script>

<template>
  <time v-if="valid" :datetime="value!" :title="formatTime(value)">{{
    relativeTime(value, now)
  }}</time>
  <span v-else>Not recorded</span>
</template>
