import { defineConfig } from 'vitest/config'
import vue from '@vitejs/plugin-vue'
import { resolve } from 'node:path'

export default defineConfig({
  plugins: [vue()],
  build: {
    rolldownOptions: {
      input: {
        overview: resolve(import.meta.dirname, 'index.html'),
        alerts: resolve(import.meta.dirname, 'alerts/index.html'),
      },
    },
  },
  server: { proxy: { '/api': 'http://127.0.0.1:8000' } },
  test: { environment: 'jsdom', restoreMocks: true, clearMocks: true },
})
