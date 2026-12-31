<script setup>
import { ref, onMounted } from 'vue'
import { api, get, attempt } from '../api'

const events = ref([])
const quarantine = ref([])
const onlyBlocked = ref(false)
const check = ref(null)
const shown = ref(null)

async function load() {
  events.value = await get('/api/audit?limit=200' + (onlyBlocked.value ? '&result=' + encodeURIComponent('차단') : '')).catch(() => [])
  quarantine.value = await get('/api/quarantine').catch(() => [])
}

async function verify() {
  check.value = await attempt(() => get('/api/audit/verify'))
}

async function view(q) {
  await attempt(async () => {
    shown.value = { name: q.name, text: await (await api('GET', `/api/quarantine/${q.version_id}/content`)).text() }
  })
  await load()
}

const time = (ts) => new Date(ts).toLocaleTimeString('ko-KR')
const tone = (r) => ({ 성공: 'ok', 차단: 'bad', 실패: 'wait' })[r] || ''
onMounted(load)
</script>

<template>
  <div class="stack">
    <section class="card stack">
      <div class="spread">
        <h2>이력</h2>
        <div class="row">
          <label class="check"><input v-model="onlyBlocked" type="checkbox" @change="load" /> 차단된 시도만</label>
          <button @click="load">새로 고침</button>
          <button id="verify" class="primary" @click="verify">위·변조 검증</button>
        </div>
      </div>
      <p v-if="check" class="verdict" :class="check.ok ? 'good' : 'broken'">
        {{ check.ok ? `이력 ${check.count ?? ''}건이 처음부터 끝까지 이어져 있습니다. 고치거나 지운 흔적이 없습니다.` : `이력이 훼손됐습니다: ${check.error || check.reason || ''}` }}
      </p>
      <div class="tablewrap">
        <table v-if="events.length">
          <thead><tr><th>시각</th><th>기록한 곳</th><th>누가</th><th>어디서</th><th>무엇을</th><th>결과</th><th>상세</th></tr></thead>
          <tbody>
            <tr v-for="e in events" :key="e.seq">
              <td class="mono">{{ time(e.ts) }}</td><td>{{ e.src }}</td><td>{{ e.actor }}</td><td>{{ e.zone }} <span class="mono muted">{{ e.ip }}</span></td>
              <td>{{ e.action }}</td><td><span class="pill" :class="tone(e.result)">{{ e.result }}</span></td>
              <td class="small">{{ e.detail }}</td>
            </tr>
          </tbody>
        </table>
        <p v-else class="empty">조건에 맞는 이력이 없습니다.</p>
      </div>
    </section>

    <section class="card stack">
      <h2>격리된 파일</h2>
      <p class="muted small">검사에서 반려됐거나 삭제된 파일입니다. 보안감사만 화면으로 볼 수 있고, 열어 본 것도 이력에 남습니다.</p>
      <div class="tablewrap">
        <table v-if="quarantine.length">
          <thead><tr><th>파일</th><th>버전</th><th>소유자</th><th>격리 사유</th><th></th></tr></thead>
          <tbody>
            <tr v-for="q in quarantine" :key="q.version_id">
              <td>{{ q.name }}</td><td>v{{ q.no }}</td><td>{{ q.owner }}</td>
              <td><span class="pill" :class="q.reason === '반려' ? 'bad' : ''">{{ q.reason }}</span></td>
              <td><button @click="view(q)">열람</button></td>
            </tr>
          </tbody>
        </table>
        <p v-else class="empty">격리된 파일이 없습니다.</p>
      </div>
      <div v-if="shown" class="shown">
        <div class="spread"><strong>{{ shown.name }}</strong><button @click="shown = null">닫기</button></div>
        <pre>{{ shown.text }}</pre>
      </div>
    </section>
  </div>
</template>

<style scoped>
.check { display: flex; align-items: center; gap: 6px; font-size: 14px; color: var(--ink); }
.verdict { padding: 8px 12px; border-radius: 6px; font-weight: 600; }
.verdict.good { background: var(--ok-soft); color: var(--ok); }
.verdict.broken { background: var(--bad-soft); color: var(--bad); }
.shown { border: 1px solid var(--line); border-radius: 8px; padding: 12px 16px; background: #f8fafc; }
.shown pre { margin: 8px 0 0; white-space: pre-wrap; word-break: break-word; font-size: 14px; }
</style>
