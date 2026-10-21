<script lang="ts">
import type uPlot from 'uplot'

// uPlot loads with the first chart, keeping it out of the page's initial script.
let library: Promise<typeof uPlot> | undefined
const loadPlot = () => (library ??= import('uplot').then((module) => module.default))
</script>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, useId, watch } from 'vue'
import 'uplot/dist/uPlot.min.css'
import { formatValue, summarize, timeTick, type Unit, type Values } from './timeseries'

export interface ChartLine {
  key: string
  label: string
  values: Values
  unavailable?: boolean
}
const props = withDefaults(
  defineProps<{
    title: string
    unit: Unit
    // x values: Unix seconds, or run numbers for recorded experiments.
    timestamps: number[]
    lines: ChartLine[]
    note: string
    scale?: number
    axis?: 'time' | 'run'
  }>(),
  { scale: 1, axis: 'time' },
)

const height = 170
const captionId = `chart-${useId()}`
const host = ref<HTMLDivElement>()
const cursor = ref<number | null>(null)
let chart: uPlot | undefined
let resize: ResizeObserver | undefined
let theme: MutationObserver | undefined
let scheme: MediaQueryList | undefined
let disposed = false

const scaled = computed(() =>
  props.lines.map((line) =>
    line.values.map((value) => (value == null ? null : value * props.scale)),
  ),
)
const data = computed<uPlot.AlignedData>(() => [props.timestamps, ...scaled.value])
const summaries = computed(() =>
  props.lines.map((line, index) => ({ ...line, ...summarize(scaled.value[index]) })),
)
const empty = computed(() => summaries.value.every((line) => line.latest === null))
const format = (value: number | null | undefined) => formatValue(value, props.unit)
const utcLabel = (seconds: number) =>
  `${new Date(seconds * 1000).toISOString().slice(0, 16).replace('T', ' ')} UTC`
// The readout follows the crosshair and otherwise shows each line's latest value.
const readout = computed(() =>
  summaries.value.map((line, index) => {
    const value = cursor.value === null ? line.latest : scaled.value[index][cursor.value]
    return {
      key: line.key,
      label: line.label,
      slot: index + 1,
      missing: line.unavailable || value == null,
      value: line.unavailable ? 'unavailable' : value == null ? 'no data' : format(value),
    }
  }),
)
const readoutTime = computed(() => {
  const x = cursor.value === null ? undefined : props.timestamps[cursor.value]
  if (props.axis === 'run') return x === undefined ? 'Latest run' : `Run ${x}`
  return x === undefined ? 'Latest' : utcLabel(x)
})
const caption = computed(() =>
  summaries.value
    .map((line) =>
      line.unavailable
        ? `${line.label}: unavailable`
        : line.latest === null
          ? `${line.label}: no data in this range`
          : `${line.label}: latest ${format(line.latest)}, lowest ${format(line.min)}, highest ${format(line.max)}, ${Math.round(line.coverage * 100)}% of points measured`,
    )
    .join('; '),
)

const token = (name: string) =>
  getComputedStyle(document.documentElement).getPropertyValue(name).trim()

function options(plot: typeof uPlot, width: number): uPlot.Options {
  const muted = token('--ink-muted') || '#5b5e6b'
  const grid = token('--line-soft') || '#ddd7c8'
  const surface = token('--surface') || '#ffffff'
  const font = `12px ${token('--font-sans') || 'sans-serif'}`
  const colors = props.lines.map((_, index) => token(`--series-${index + 1}`) || muted)
  const axis = { stroke: muted, font, grid: { stroke: grid, width: 1 }, ticks: { show: false } }
  return {
    width,
    height,
    tzDate: (seconds) => plot.tzDate(new Date(seconds * 1000), 'Etc/UTC'),
    legend: { show: false },
    cursor: {
      sync: { key: props.axis === 'run' ? 'sudo-runs' : 'sudo-live' },
      y: false,
      drag: { x: true, y: false },
      points: {
        size: 8,
        width: 2,
        stroke: () => surface,
        fill: (_, index) => colors[index - 1] ?? muted,
      },
    },
    scales: {
      x:
        props.axis === 'time'
          ? { time: true }
          : { time: false, range: (_, min, max) => [min - 0.5, max + 0.5] },
      y: {
        range: (_, __, max) =>
          props.unit === 'percent' ? [0, 100] : [0, max > 0 ? max * 1.15 : 1],
      },
    },
    axes: [
      {
        ...axis,
        space: 64,
        size: 30,
        values: (_, splits, __, ___, increment) =>
          splits.map((value) =>
            props.axis === 'time'
              ? timeTick(value, increment)
              : Number.isInteger(value)
                ? `#${value}`
                : '',
          ),
      },
      {
        ...axis,
        space: 32,
        values: (_, splits) => splits.map((value) => format(value)),
        size: (_, values) =>
          values ? Math.max(...values.map((value) => String(value).length)) * 7 + 16 : 48,
      },
    ],
    series: [
      {},
      ...props.lines.map((line, index) => ({
        label: line.label,
        stroke: colors[index],
        width: 2,
        spanGaps: false,
        // Sparse experiment runs keep markers; dense time series stay as lines.
        points: {
          show: props.axis === 'run',
          size: 8,
          width: 2,
          stroke: surface,
          fill: colors[index],
        },
      })),
    ],
    hooks: {
      setCursor: [
        (self: uPlot) => {
          cursor.value = self.cursor.idx ?? null
        },
      ],
    },
  }
}

async function draw() {
  const plot = await loadPlot()
  chart?.destroy()
  chart = undefined
  if (disposed || !host.value) return
  chart = new plot(options(plot, Math.max(240, host.value.clientWidth)), data.value, host.value)
}

onMounted(() => {
  draw()
  if (typeof ResizeObserver !== 'undefined' && host.value) {
    resize = new ResizeObserver(([entry]) => {
      const width = Math.max(240, Math.floor(entry.contentRect.width))
      if (chart && width !== chart.width) chart.setSize({ width, height })
    })
    resize.observe(host.value)
  }
  // Canvas colours are resolved once, so a theme switch redraws the chart.
  theme = new MutationObserver(draw)
  theme.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] })
  scheme = window.matchMedia?.('(prefers-color-scheme: dark)')
  scheme?.addEventListener?.('change', draw)
})
watch(data, (value) => chart?.setData(value))
watch(() => props.lines.map((line) => line.key).join(), draw)
onBeforeUnmount(() => {
  disposed = true
  resize?.disconnect()
  theme?.disconnect()
  scheme?.removeEventListener?.('change', draw)
  chart?.destroy()
})
</script>

<template>
  <figure class="live-chart" :aria-describedby="captionId">
    <figcaption class="live-chart-head">
      <span class="live-chart-title">{{ title }}</span>
      <span class="live-chart-time">{{ readoutTime }}</span>
    </figcaption>
    <ul class="live-chart-readout" aria-label="Values">
      <li v-for="line in readout" :key="line.key">
        <i :class="`series-key series-${line.slot}`" aria-hidden="true"></i>
        <span class="live-chart-value" :class="{ 'is-missing': line.missing }">{{
          line.value
        }}</span>
        <span class="live-chart-label">{{ line.label }}</span>
      </li>
    </ul>
    <div class="live-chart-plot">
      <div ref="host" class="live-chart-canvas" aria-hidden="true"></div>
      <p v-if="empty" class="live-chart-empty">No measurements in this range</p>
    </div>
    <p :id="captionId" class="sr-only">{{ caption }}</p>
    <p class="live-chart-note">{{ note }}</p>
  </figure>
</template>
