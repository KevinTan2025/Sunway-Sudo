import { defineConfig } from 'vitest/config'
import { loadEnv } from 'vite'
import vue from '@vitejs/plugin-vue'
import { resolve } from 'node:path'

export default defineConfig(({ mode }) => {
  // SUDO_API_PROXY (environment or an ignored .env.local) points local development at another API.
  const env = loadEnv(mode, import.meta.dirname, 'SUDO_')
  return {
    plugins: [vue()],
    build: {
      // The production CSP only allows same-origin files, so never inline assets as data: URIs.
      assetsInlineLimit: 0,
      rolldownOptions: {
        input: {
          overview: resolve(import.meta.dirname, 'index.html'),
          alerts: resolve(import.meta.dirname, 'alerts/index.html'),
        },
      },
    },
    server: {
      proxy: {
        '/api': {
          target: env.SUDO_API_PROXY || 'http://127.0.0.1:8000',
          changeOrigin: true,
        },
      },
    },
    test: { environment: 'jsdom', restoreMocks: true, clearMocks: true },
  }
})
