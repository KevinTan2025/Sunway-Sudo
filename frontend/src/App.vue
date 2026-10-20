<script setup lang="ts">
import { computed, ref } from 'vue'
import AlertCenter from './AlertCenter.vue'
import AppFooter from './AppFooter.vue'
import AppHeader from './AppHeader.vue'
import FileBrowser from './FileBrowser.vue'
import OverviewPage from './OverviewPage.vue'
import { directoryPath } from './browse'
import { environmentForOrigin, operatorAccess, type Environment } from './environment'

const browsePath = directoryPath(window.location.pathname)
const alertsPage = ['/alerts', '/alerts/', '/operator/alerts', '/operator/alerts/'].includes(
  window.location.pathname,
)
const page = browsePath !== null ? 'files' : alertsPage ? 'alerts' : 'overview'
const operator = operatorAccess(window.location.origin, window.location.pathname)
const hostEnvironment = environmentForOrigin(window.location.origin)
const reportedEnvironment = ref<Environment | null>(null)
const overallStatus = ref<{ tone: string; label: string } | null>(null)
const environment = computed(() => hostEnvironment ?? reportedEnvironment.value)
const environmentLabel = computed(() =>
  environment.value === 'production'
    ? 'Production'
    : environment.value === 'development'
      ? 'Development'
      : 'Environment unverified',
)
</script>

<template>
  <a class="skip-link" href="#main">Skip to content</a>
  <AppHeader
    :page="page"
    :environment="environment"
    :environment-label="environmentLabel"
    :status="page === 'overview' ? overallStatus : null"
  />

  <main v-if="browsePath !== null" id="main" class="site-main" tabindex="-1">
    <FileBrowser :path="browsePath" />
  </main>
  <main v-else-if="alertsPage" id="main" class="site-main alerts-page page" tabindex="-1">
    <AlertCenter :can-acknowledge="operator.canAcknowledge" :operator-api="operator.operatorApi" />
  </main>
  <main v-else id="main" class="site-main" tabindex="-1">
    <OverviewPage
      :host-environment="hostEnvironment"
      @status="overallStatus = $event"
      @environment="reportedEnvironment = $event"
    />
  </main>

  <AppFooter :environment-label="environmentLabel">
    <span v-if="browsePath !== null">Directory information is supplied by the browsing API.</span
    ><span v-else-if="alertsPage">Alert records update every 30 seconds.</span
    ><span v-else>Service states are reported by the status API.</span>
  </AppFooter>
</template>
