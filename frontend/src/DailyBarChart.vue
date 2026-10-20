<script setup lang="ts">
import { computed, useId } from 'vue'
import type { HistoryDay } from './history'
import { formatBytes } from './status'

const props = defineProps<{ days: HistoryDay[]; range: string }>()
const width = 720
const height = 168
const top = 8
const hatchId = `hatch-${useId()}`
const observed = computed(() =>
  props.days.flatMap((day) =>
    (day.state === 'complete' || day.state === 'partial') && day.download_bytes != null
      ? [day.download_bytes]
      : [],
  ),
)
// Without an observed day there is no peak to report, not a zero peak.
const peak = computed(() => (observed.value.length ? Math.max(...observed.value) : null))
const peakLabel = computed(() =>
  peak.value == null ? 'No observed days' : `Peak ${formatBytes(peak.value)}`,
)
const scale = computed(() => Math.max(1, peak.value ?? 0))
const slot = computed(() => width / Math.max(1, props.days.length))
const gap = computed(() => Math.min(4, slot.value * 0.25))
const bars = computed(() =>
  props.days.map((day, index) => {
    const x = index * slot.value + gap.value / 2
    const barWidth = Math.max(1, slot.value - gap.value)
    // Missing and future days have no value; they are drawn as placeholders, never as zero.
    const value = day.state === 'missing' || day.state === 'future' ? null : day.download_bytes
    const barHeight =
      value == null ? 0 : Math.max(value > 0 ? 3 : 1.5, (value / scale.value) * (height - top))
    return {
      date: day.date,
      state: day.state,
      x,
      width: barWidth,
      y: height - barHeight,
      height: barHeight,
      value,
      label: `${day.date} · ${
        value == null
          ? day.state === 'future'
            ? 'future day'
            : 'not observed'
          : formatBytes(value)
      }${day.state === 'partial' ? ' · partial coverage' : ''}`,
    }
  }),
)
const counts = computed(() => {
  const result = { complete: 0, partial: 0, missing: 0, future: 0 }
  for (const day of props.days) result[day.state]++
  return result
})
const summary = computed(
  () =>
    `Daily download bytes for ${props.range}: ${peak.value == null ? 'no observed days' : `peak ${formatBytes(peak.value)}`}; ` +
    `${counts.value.complete} complete, ${counts.value.partial} partial, ${counts.value.missing} missing and ${counts.value.future} future days.`,
)
const ticks = computed(() => {
  const days = props.days
  if (!days.length) return []
  const picks = [0, Math.floor((days.length - 1) / 2), days.length - 1]
  return [...new Set(picks)].map((index) => days[index].date)
})
</script>

<template>
  <figure class="daily-chart">
    <figcaption class="daily-chart-head">
      <span class="small-label">Daily download bytes</span>
      <span class="daily-chart-peak">{{ peakLabel }}</span>
    </figcaption>
    <svg
      :viewBox="`0 0 ${width} ${height}`"
      preserveAspectRatio="none"
      role="img"
      :aria-label="summary"
      class="daily-chart-plot"
    >
      <defs>
        <pattern
          :id="hatchId"
          width="6"
          height="6"
          patternUnits="userSpaceOnUse"
          patternTransform="rotate(45)"
        >
          <line x1="0" y1="0" x2="0" y2="6" class="hatch-line" />
        </pattern>
      </defs>
      <line :x1="0" :x2="width" :y1="height - 0.5" :y2="height - 0.5" class="chart-baseline" />
      <g v-for="bar in bars" :key="bar.date">
        <rect
          v-if="bar.state === 'missing'"
          :x="bar.x"
          :y="top"
          :width="bar.width"
          :height="height - top"
          :fill="`url(#${hatchId})`"
          class="bar-missing"
        >
          <title>{{ bar.label }}</title>
        </rect>
        <rect
          v-else-if="bar.state === 'future'"
          :x="bar.x"
          :y="height - 3"
          :width="bar.width"
          height="3"
          class="bar-future"
        >
          <title>{{ bar.label }}</title>
        </rect>
        <rect
          v-else
          :x="bar.x"
          :y="bar.y"
          :width="bar.width"
          :height="bar.height"
          rx="2"
          :class="bar.state === 'partial' ? 'bar-partial' : 'bar-complete'"
        >
          <title>{{ bar.label }}</title>
        </rect>
      </g>
    </svg>
    <div class="daily-chart-axis" aria-hidden="true">
      <span v-for="tick in ticks" :key="tick">{{ tick }}</span>
    </div>
    <ul class="daily-chart-legend" aria-label="Chart legend">
      <li><i class="legend-complete"></i>Complete</li>
      <li><i class="legend-partial"></i>Partial coverage</li>
      <li><i class="legend-missing"></i>Not observed</li>
      <li><i class="legend-future"></i>Future</li>
    </ul>
  </figure>
</template>
