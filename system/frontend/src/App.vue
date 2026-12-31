<script setup>
import { onMounted, ref, computed } from 'vue'
import { api, get, notice, ZONE } from './api'
import Login from './views/Login.vue'
import Files from './views/Files.vue'
import Exports from './views/Exports.vue'
import Audit from './views/Audit.vue'

const config = ref({ demo: false, gate_url: '', accounts: [] })
const me = ref(null)
const tab = ref('files')
const ready = ref(false)

const isAuditor = computed(() => me.value?.roles?.includes('auditor'))
const external = computed(() => me.value?.zone === 'external')
const tabs = computed(() => {
  if (external.value) return [['exports', '받은 반출 파일']]
  const t = [['files', '파일'], ['exports', '반출']]
  if (isAuditor.value) t.push(['audit', '감사'])
  return t
})

function entered(user) {
  me.value = user
  tab.value = user.zone === 'external' ? 'exports' : 'files'
}

async function logout() {
  await api('POST', '/logout').catch(() => {})
  notice.text = ''
  me.value = null
}

onMounted(async () => {
  config.value = await get('/config').catch(() => config.value)
  await get('/api/me').then(entered).catch(() => {})
  ready.value = true
})
</script>

<template>
  <div v-if="notice.text" class="notice" :class="notice.kind" role="status">{{ notice.text }}</div>
  <template v-if="ready">
    <Login v-if="!me" :config="config" @entered="entered" />
    <div v-else class="shell">
      <header class="bar">
        <div class="brand">협력사 파일 수발신</div>
        <nav class="tabs">
          <button v-for="[key, label] in tabs" :key="key" :class="{ on: tab === key }" @click="tab = key">{{ label }}</button>
        </nav>
        <div class="who">
          <span class="pill" :class="me.type === 'partner' ? 'exit' : 'accent'">{{ me.type === 'partner' ? '협력사' : '임직원' }}</span>
          <span v-if="isAuditor" class="pill">보안감사</span>
          <strong>{{ me.name }}</strong>
          <span class="muted small">{{ ZONE[me.zone] }}에서 접속</span>
          <button @click="logout">로그아웃</button>
        </div>
      </header>
      <main class="page">
        <Files v-if="tab === 'files'" :me="me" @go-exports="tab = 'exports'" />
        <Exports v-else-if="tab === 'exports'" :me="me" :config="config" />
        <Audit v-else-if="tab === 'audit'" />
      </main>
    </div>
  </template>
</template>

<style scoped>
.shell { min-height: 100%; display: grid; grid-template-rows: auto 1fr; }
.bar {
  display: flex; align-items: center; gap: 20px; flex-wrap: wrap; padding: 10px 24px;
  background: var(--ink); color: #fff;
}
.brand { font-weight: 800; font-size: 17px; letter-spacing: -0.01em; }
.tabs { display: flex; gap: 4px; flex: 1; }
.tabs button { background: none; border: 0; color: #b9c4d0; padding: 6px 14px; border-radius: 6px; font-weight: 600; }
.tabs button.on { background: rgba(255, 255, 255, 0.14); color: #fff; }
.who { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.who .muted { color: #b9c4d0; }
.who button { background: none; color: #fff; border-color: rgba(255, 255, 255, 0.35); }
.page { padding: 24px; max-width: 1280px; width: 100%; margin: 0 auto; }
</style>
