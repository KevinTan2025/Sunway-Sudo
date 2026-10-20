import { createApp } from 'vue'
import '@fontsource-variable/inter'
import '@fontsource-variable/jetbrains-mono/wght.css'
import '@fontsource/m-plus-rounded-1c/latin-800.css'
import './styles/tokens.css'
import './styles/base.css'
import './styles/components.css'
import './styles/layout.css'
import './styles/overview.css'
import './styles/files.css'
import App from './App.vue'
import { applyTheme, readTheme } from './theme'

// Apply a saved theme before the first render so the page does not flash.
applyTheme(readTheme())
createApp(App).mount('#app')
