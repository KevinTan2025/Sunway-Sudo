import { onMounted, onUnmounted, ref } from 'vue'

// One shared clock keeps every relative time on the page consistent.
const now = ref(Date.now())
let users = 0
let timer: ReturnType<typeof setInterval> | undefined

export function useNow() {
  onMounted(() => {
    if (users++ === 0) {
      now.value = Date.now()
      timer = setInterval(() => {
        now.value = Date.now()
      }, 5_000)
    }
  })
  onUnmounted(() => {
    if (--users === 0) {
      clearInterval(timer)
      timer = undefined
    }
  })
  return now
}
