<script setup>
import { ref, computed, onMounted, onUnmounted } from 'vue'
import { api, get, attempt, say, FILE_STATUS, PERM, date, inDays } from '../api'

const props = defineProps({ me: Object })
const emit = defineEmits(['go-exports'])
const employee = computed(() => props.me.type === 'employee')

const spaces = ref([])
const files = ref([])
const users = ref([])
const partners = ref([])
const picked = ref(null) // 선택한 파일의 상세
const viewer = ref(null) // { name, text, watermark }
const loaded = ref(false)
const panel = ref('') // 열려 있는 입력 폼: share | export

const newSpace = ref({ name: '', partner_id: '' })
const up = ref({ space_id: '', share_to: '', perms: ['view'], days: 7 })
const share = ref({ user_id: '', perms: ['view'], days: 7 })
const exp = ref({ recipients: [], approver: '', reason: '', days: 7, max_downloads: 1 })
const fileInput = ref(null)
const versionInput = ref(null)

const tone = (s) => ({ ACTIVE: 'ok', REJECTED: 'bad', SCANNING: 'wait', HOLD: 'wait' })[s] || ''
const nameOf = (id) => users.value.find((u) => u.id === id)?.name || id
const partnerName = (id) => partners.value.find((p) => p.id === id)?.name || id
const partnerUsers = (pid) => users.value.filter((u) => u.type === 'partner' && u.partner === pid)
const approvers = computed(() => users.value.filter((u) => u.type === 'employee' && u.id !== props.me.id))
const upSpace = computed(() => spaces.value.find((s) => s.id === up.value.space_id))

let timer = null
async function load() {
  files.value = await get('/api/files').catch(() => files.value)
  if (picked.value) await open(picked.value.id, true)
  // 검사는 뒤에서 돈다. 끝날 때까지 잠깐씩 다시 읽는다.
  clearTimeout(timer)
  const busy = files.value.some((f) => f.status === 'SCANNING') || picked.value?.versions?.some((v) => v.status === 'SCANNING')
  if (busy) timer = setTimeout(load, 700)
}

async function open(id, quiet) {
  try {
    picked.value = await get('/api/files/' + id)
  } catch (e) {
    picked.value = null
    if (!quiet) say('거부됨: ' + e.message, 'deny')
  }
  if (!quiet) panel.value = ''
}

async function createSpace() {
  const r = await attempt(async () => (await api('POST', '/api/spaces', newSpace.value)).json(), '공간을 만들었습니다')
  if (!r) return
  spaces.value = await get('/api/spaces')
  up.value.space_id = r.id
  newSpace.value = { name: '', partner_id: '' }
}

async function upload() {
  const file = fileInput.value.files[0]
  if (!file) return say('올릴 파일을 고르세요', 'deny')
  const fd = new FormData()
  fd.append('space_id', up.value.space_id)
  if (up.value.share_to)
    fd.append('shares', JSON.stringify([{ user_id: up.value.share_to, perms: up.value.perms, expires_at: inDays(up.value.days) }]))
  fd.append('file', file)
  const r = await attempt(async () => (await api('POST', '/api/files', fd)).json(), '올렸습니다. 보안검사를 통과하면 공유됩니다')
  if (!r) return
  fileInput.value.value = ''
  await load()
  await open(r.id)
}

async function newVersion() {
  const file = versionInput.value.files[0]
  if (!file) return
  const fd = new FormData()
  fd.append('file', file)
  await attempt(() => api('POST', `/api/files/${picked.value.id}/versions`, fd), '새 버전을 올렸습니다. 검사를 통과하면 현재 버전이 됩니다')
  versionInput.value.value = ''
  await load()
}

async function view() {
  const f = picked.value
  await attempt(async () => {
    const r = await api('GET', `/api/files/${f.id}/content`)
    let mark = r.headers.get('X-Watermark') || ''
    try {
      mark = decodeURIComponent(mark)
    } catch {}
    viewer.value = { name: f.name, text: await r.text(), watermark: mark }
  })
}

async function download() {
  const f = picked.value
  await attempt(async () => {
    const blob = await (await api('GET', `/api/files/${f.id}/content?mode=download`)).blob()
    const a = document.createElement('a')
    a.href = URL.createObjectURL(blob)
    a.download = f.name
    a.click()
    URL.revokeObjectURL(a.href)
  }, '내려받았습니다')
}

async function addShare() {
  const q = { user_id: share.value.user_id, perms: share.value.perms, expires_at: inDays(share.value.days) }
  if (await attempt(() => api('POST', `/api/files/${picked.value.id}/shares`, q), '공유했습니다')) {
    panel.value = ''
    await load()
  }
}

async function revokeShare(s) {
  await attempt(() => api('DELETE', `/api/files/${picked.value.id}/shares/${s.id}`), '공유를 회수했습니다')
  await load()
}

async function requestExport() {
  const q = { file_id: picked.value.id, recipients: exp.value.recipients, approver: exp.value.approver, reason: exp.value.reason,
    expires_at: inDays(exp.value.days), max_downloads: exp.value.max_downloads }
  if (await attempt(() => api('POST', '/api/exports', q), '반출을 신청했습니다')) {
    panel.value = ''
    emit('go-exports')
  }
}

async function remove() {
  if (!confirm(`'${picked.value.name}' 파일을 삭제할까요? 모든 공유가 회수되고 원본은 격리 보관됩니다.`)) return
  if (await attempt(() => api('DELETE', '/api/files/' + picked.value.id), '삭제했습니다')) {
    picked.value = null
    await load()
  }
}

async function rescan() {
  await attempt(() => api('POST', `/api/files/${picked.value.id}/rescan`), '다시 검사합니다')
  await load()
}

onMounted(async () => {
  spaces.value = await get('/api/spaces').catch(() => [])
  if (employee.value) {
    users.value = await get('/api/users').catch(() => [])
    partners.value = await get('/api/partners').catch(() => [])
    up.value.space_id = spaces.value[0]?.id || ''
  }
  loaded.value = true
  await load()
})
onUnmounted(() => clearTimeout(timer))
</script>

<template>
  <div class="split">
    <div class="stack">
      <section v-if="employee && loaded" class="card stack">
        <h2>파일 올리기</h2>
        <form v-if="!spaces.length || !up.space_id" class="row end" @submit.prevent="createSpace">
          <label class="grow">새 협업 공간 이름 <input id="space-name" v-model="newSpace.name" required placeholder="예: 알파설비 협업" /></label>
          <label class="grow">대상 협력사
            <select id="space-partner" v-model="newSpace.partner_id" required>
              <option value="" disabled>협력사 선택</option>
              <option v-for="p in partners" :key="p.id" :value="p.id">{{ p.name }}</option>
            </select>
          </label>
          <button class="primary">공간 만들기</button>
          <button v-if="spaces.length" type="button" @click="up.space_id = spaces[0].id">취소</button>
        </form>
        <form v-else class="stack" @submit.prevent="upload">
          <div class="row end">
            <label class="grow">협업 공간
              <select v-model="up.space_id" @change="up.share_to = ''">
                <option v-for="s in spaces" :key="s.id" :value="s.id">{{ s.name }} — {{ partnerName(s.partner_id) }}</option>
              </select>
            </label>
            <button type="button" @click="up.space_id = ''">새 공간</button>
          </div>
          <label>파일 <input id="upload-file" ref="fileInput" type="file" required /></label>
          <div class="row end">
            <label class="grow">공유 대상 (선택)
              <select id="upload-share" v-model="up.share_to">
                <option value="">공유하지 않음</option>
                <option v-for="u in partnerUsers(upSpace?.partner_id)" :key="u.id" :value="u.id">{{ u.name }}</option>
              </select>
            </label>
            <label v-if="up.share_to">만료 <select v-model.number="up.days"><option :value="1">1일</option><option :value="7">7일</option><option :value="30">30일</option></select></label>
          </div>
          <div v-if="up.share_to" class="row">
            <label v-for="p in ['view', 'edit', 'download']" :key="p" class="check"><input v-model="up.perms" type="checkbox" :value="p" /> {{ PERM[p] }}</label>
          </div>
          <div class="spread">
            <span class="muted small">이 공간의 파일은 {{ partnerName(upSpace?.partner_id) }} 직원에게만 공유할 수 있습니다.</span>
            <button id="upload-go" class="primary">올리기</button>
          </div>
        </form>
      </section>

      <section class="card stack">
        <div class="spread">
          <h2>{{ employee ? '내 파일과 공유받은 파일' : '공유받은 파일' }}</h2>
          <button @click="load">새로 고침</button>
        </div>
        <div class="tablewrap">
          <table v-if="files.length">
            <thead><tr><th>이름</th><th>상태</th><th>협력사</th><th>소유자</th></tr></thead>
            <tbody>
              <tr v-for="f in files" :key="f.id" class="pick" :class="{ on: picked?.id === f.id }" @click="open(f.id)">
                <td><button class="link">{{ f.name }}</button></td>
                <td><span class="pill" :class="tone(f.status)">{{ FILE_STATUS[f.status] }}</span></td>
                <td>{{ employee ? partnerName(f.partner_id) : f.partner_id }}</td>
                <td>{{ f.mine ? '나' : nameOf(f.owner) }}</td>
              </tr>
            </tbody>
          </table>
          <p v-else class="empty">{{ employee ? '아직 파일이 없습니다. 위에서 파일을 올려 보세요.' : '공유받은 파일이 없습니다. 다른 협력사의 파일은 여기에 나타나지 않습니다.' }}</p>
        </div>
      </section>
    </div>

    <section class="card stack detail">
      <p v-if="!picked" class="empty">파일을 고르면 상세가 여기에 나옵니다.</p>
      <template v-else>
        <div class="spread">
          <h2>{{ picked.name }}</h2>
          <span class="pill" :class="tone(picked.status)">{{ FILE_STATUS[picked.status] }}</span>
        </div>
        <p v-if="picked.status === 'REJECTED'" class="warn">보안검사에서 반려되어 격리됐습니다. 사유: {{ picked.versions[0]?.reject_reason }}</p>
        <div class="row">
          <button id="act-view" class="primary" :disabled="!picked.can.view" @click="view">열람</button>
          <button id="act-download" :disabled="!picked.can.download" @click="download">다운로드</button>
          <button v-if="picked.can.edit" @click="versionInput.click()">새 버전 올리기</button>
          <input ref="versionInput" type="file" hidden @change="newVersion" />
          <button v-if="picked.mine && picked.status !== 'REJECTED'" @click="panel = panel === 'share' ? '' : 'share'">공유 추가</button>
          <button v-if="picked.can.export && employee" id="act-export" class="exit" @click="panel = panel === 'export' ? '' : 'export'">반출 신청</button>
          <button v-if="picked.mine && picked.status === 'HOLD'" @click="rescan">다시 검사</button>
          <button v-if="picked.mine" class="danger" @click="remove">삭제</button>
        </div>
        <p v-if="!employee" class="muted small">내 권한: {{ Object.keys(PERM).filter((p) => picked.can[p]).map((p) => PERM[p]).join(', ') || '없음' }}</p>

        <form v-if="panel === 'share'" class="sub stack" @submit.prevent="addShare">
          <h3>공유 추가</h3>
          <div class="row end">
            <label class="grow">대상
              <select v-model="share.user_id" required>
                <option value="" disabled>사용자 선택</option>
                <option v-for="u in users.filter((u) => u.id !== me.id)" :key="u.id" :value="u.id">{{ u.name }}{{ u.partner ? ' · ' + partnerName(u.partner) : '' }}</option>
              </select>
            </label>
            <label>만료 <select v-model.number="share.days"><option :value="1">1일</option><option :value="7">7일</option><option :value="30">30일</option></select></label>
          </div>
          <div class="row">
            <label v-for="(label, p) in PERM" :key="p" class="check"><input v-model="share.perms" type="checkbox" :value="p" /> {{ label }}</label>
          </div>
          <div class="row"><button class="primary">공유</button></div>
        </form>

        <form v-if="panel === 'export'" class="sub exitbox stack" @submit.prevent="requestExport">
          <h3>반출 신청</h3>
          <p class="muted small">사외로 내보내려면 보안검사, 결재, 잠금(DRM) 세 단계를 모두 거쳐야 합니다.</p>
          <div class="row">
            <span class="small muted">수신자</span>
            <label v-for="u in partnerUsers(picked.partner_id)" :key="u.id" class="check"><input v-model="exp.recipients" type="checkbox" :value="u.id" /> {{ u.name }}</label>
          </div>
          <div class="row end">
            <label class="grow">결재자
              <select id="exp-approver" v-model="exp.approver" required>
                <option value="" disabled>결재자 선택</option>
                <option v-for="u in approvers" :key="u.id" :value="u.id">{{ u.name }}</option>
              </select>
            </label>
            <label>유효기간 <select v-model.number="exp.days"><option :value="1">1일</option><option :value="7">7일</option><option :value="30">30일</option></select></label>
            <label>다운로드 횟수 <select v-model.number="exp.max_downloads"><option v-for="n in 5" :key="n" :value="n">{{ n }}회</option></select></label>
          </div>
          <label>반출 사유 <input id="exp-reason" v-model="exp.reason" required placeholder="예: 설비 점검 협의" /></label>
          <div class="row"><button id="exp-go" class="exit">신청</button></div>
        </form>

        <div>
          <h3>버전</h3>
          <table>
            <thead><tr><th>번호</th><th>상태</th><th>올린 사람</th><th>올린 때</th><th>크기</th></tr></thead>
            <tbody>
              <tr v-for="v in picked.versions" :key="v.id">
                <td>v{{ v.no }} <span v-if="v.id === picked.current_version" class="pill accent">현재</span></td>
                <td><span class="pill" :class="tone(v.status)">{{ FILE_STATUS[v.status] || '격리' }}</span> <span v-if="v.status === 'REJECTED'" class="small muted">{{ v.reject_reason }}</span></td>
                <td>{{ nameOf(v.created_by) }}</td>
                <td>{{ date(v.created_at) }}</td>
                <td>{{ v.size.toLocaleString() }} B</td>
              </tr>
            </tbody>
          </table>
        </div>

        <div v-if="picked.mine">
          <h3>공유 현황</h3>
          <table v-if="picked.shares?.length">
            <thead><tr><th>대상</th><th>권한</th><th>만료</th><th>상태</th><th></th></tr></thead>
            <tbody>
              <tr v-for="s in picked.shares" :key="s.id">
                <td>{{ nameOf(s.user_id) }}</td>
                <td>{{ s.perms.map((p) => PERM[p]).join(', ') }}</td>
                <td>{{ date(s.expires_at) }}</td>
                <td><span class="pill" :class="s.revoked ? '' : s.active ? 'ok' : 'wait'">{{ s.revoked ? '회수됨' : s.active ? '공유 중' : '검사 통과 대기' }}</span></td>
                <td><button v-if="!s.revoked" class="danger" @click="revokeShare(s)">회수</button></td>
              </tr>
            </tbody>
          </table>
          <p v-else class="muted small">공유한 사람이 없습니다.</p>
        </div>
      </template>
    </section>
  </div>

  <div v-if="viewer" class="overlay" @click.self="viewer = null">
    <div class="viewer">
      <div class="spread vhead">
        <strong>{{ viewer.name }}</strong>
        <span class="muted small">화면 열람 전용 · 내용은 검사실에서 풀어 화면으로만 보냅니다</span>
        <button @click="viewer = null">닫기</button>
      </div>
      <div class="paper">
        <pre>{{ viewer.text }}</pre>
        <div class="marks" aria-hidden="true"><span v-for="n in 24" :key="n">{{ viewer.watermark }}</span></div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.split { display: grid; grid-template-columns: minmax(0, 5fr) minmax(0, 6fr); gap: 20px; align-items: start; }
.check { display: flex; align-items: center; gap: 6px; font-size: 14px; color: var(--ink); }
.sub { border: 1px solid var(--line); border-radius: 8px; padding: 14px 16px; background: #f8fafc; }
.exitbox { border-color: var(--exit); background: var(--exit-soft); }
.warn { background: var(--bad-soft); color: var(--bad); padding: 8px 12px; border-radius: 6px; font-weight: 600; }
.detail h3 { margin-bottom: 4px; }
.overlay { position: fixed; inset: 0; background: rgba(21, 32, 45, 0.55); display: grid; place-items: center; padding: 24px; z-index: 10; }
.viewer { background: var(--surface); border-radius: 10px; width: min(860px, 100%); max-height: 86vh; display: grid; grid-template-rows: auto 1fr; overflow: hidden; }
.vhead { padding: 12px 18px; border-bottom: 1px solid var(--line); }
.paper { position: relative; overflow: auto; min-height: 320px; }
.paper pre { margin: 0; padding: 24px; white-space: pre-wrap; word-break: break-word; font-family: ui-monospace, Consolas, monospace; font-size: 14px; }
.marks { position: absolute; inset: 0; overflow: hidden; pointer-events: none; display: grid; grid-template-columns: repeat(3, 1fr); align-content: space-around; }
.marks span { transform: rotate(-24deg); text-align: center; color: rgba(179, 38, 30, 0.2); font-weight: 700; font-size: 14px; white-space: nowrap; }
</style>
