<script setup>
import { ref, computed, onMounted, onUnmounted } from 'vue'
import { api, get, attempt, EXPORT_STATUS, date } from '../api'

const props = defineProps({ me: Object, config: Object })
const employee = computed(() => props.me.type === 'employee')

const requested = ref([])
const inbox = ref([])
const received = ref([])
const comment = ref({})

const tone = (s) => ({ RELEASED: 'exit', REJECTED: 'bad', REVOKED: '', EXPIRED: '', PENDING_APPROVAL: 'wait', SCANNING: 'wait', HOLD: 'wait', DRM_FAILED: 'bad' })[s] ?? ''
const done = (s) => ['REJECTED', 'REVOKED', 'EXPIRED'].includes(s)
const STEPS = ['보안검사', '결재', '잠금(DRM)']
// 세 도장 중 몇 개를 받았는지
const stamps = (s) => ({ PENDING_APPROVAL: 1, DRM: 2, DRM_FAILED: 2, RELEASED: 3 })[s] || 0

let timer = null
async function load() {
  if (employee.value) {
    requested.value = await get('/api/exports?box=requested').catch(() => [])
    inbox.value = await get('/api/exports?box=approve').catch(() => [])
  } else {
    received.value = await get('/api/exports?box=received').catch(() => [])
  }
  clearTimeout(timer)
  if (requested.value.some((e) => e.status === 'SCANNING')) timer = setTimeout(load, 700)
}

async function decide(e, approve) {
  const r = await attempt(async () => (await api('POST', `/api/exports/${e.id}/decision`, { approve, comment: comment.value[e.id] || '' })).json(),
    approve ? '승인했습니다. 잠금(DRM) 처리 후 반출됩니다' : '반려했습니다')
  if (r) await load()
}

async function revoke(e) {
  if (await attempt(() => api('POST', `/api/exports/${e.id}/revoke`), '회수했습니다. 더 이상 받을 수 없습니다')) await load()
}

const later = () => setTimeout(load, 800)
const link = (e) => `${props.config.gate_url}/exports/${e.id}/download`

onMounted(load)
onUnmounted(() => clearTimeout(timer))
</script>

<template>
  <div class="stack">
    <template v-if="employee">
      <section class="card stack">
        <div class="spread"><h2>결재함</h2><button @click="load">새로 고침</button></div>
        <div class="tablewrap">
          <table v-if="inbox.length">
            <thead><tr><th>파일</th><th>신청자</th><th>수신자</th><th>사유</th><th>상태</th><th>결재</th></tr></thead>
            <tbody>
              <tr v-for="e in inbox" :key="e.id">
                <td>{{ e.file_name }}</td><td>{{ e.requester }}</td><td>{{ e.recipients.join(', ') }}</td><td>{{ e.reason }}</td>
                <td><span class="pill" :class="tone(e.status)">{{ EXPORT_STATUS[e.status] }}</span></td>
                <td>
                  <div v-if="e.status === 'PENDING_APPROVAL' || e.status === 'DRM_FAILED'" class="row">
                    <input v-model="comment[e.id]" class="grow" placeholder="의견" />
                    <button class="primary approve" @click="decide(e, true)">승인</button>
                    <button v-if="e.status === 'PENDING_APPROVAL'" class="danger" @click="decide(e, false)">반려</button>
                  </div>
                  <span v-else class="muted small">{{ e.comment }}</span>
                </td>
              </tr>
            </tbody>
          </table>
          <p v-else class="empty">결재할 건이 없습니다.</p>
        </div>
      </section>

      <section class="card stack">
        <h2>내가 신청한 반출</h2>
        <div class="tablewrap">
          <table v-if="requested.length">
            <thead><tr><th>파일</th><th>수신자</th><th>결재자</th><th>받은 도장</th><th>상태</th><th>유효기간</th><th></th></tr></thead>
            <tbody>
              <tr v-for="e in requested" :key="e.id">
                <td>{{ e.file_name }}</td><td>{{ e.recipients.join(', ') }}</td><td>{{ e.approver }}</td>
                <td><span v-for="(s, i) in STEPS" :key="s" class="stamp" :class="{ got: i < stamps(e.status) }">{{ s }}</span></td>
                <td><span class="pill" :class="tone(e.status)">{{ EXPORT_STATUS[e.status] }}</span> <span v-if="e.comment" class="small muted">{{ e.comment }}</span></td>
                <td>{{ date(e.expires_at) }} · {{ e.max_downloads }}회</td>
                <td><button v-if="!done(e.status)" class="danger" @click="revoke(e)">회수</button></td>
              </tr>
            </tbody>
          </table>
          <p v-else class="empty">신청한 반출이 없습니다. 파일 화면에서 파일을 고르고 '반출 신청'을 누르세요.</p>
        </div>
      </section>
    </template>

    <section v-else class="card stack">
      <div class="spread"><h2>받은 반출 파일</h2><button @click="load">새로 고침</button></div>
      <p class="muted small">반출구를 통해 내려받습니다. 받은 파일에는 잠금(DRM)이 걸려 있고, 받을 때마다 기록이 남습니다.</p>
      <div class="tablewrap">
        <table v-if="received.length">
          <thead><tr><th>파일</th><th>보낸 사람</th><th>유효기간</th><th>받은 횟수</th><th></th></tr></thead>
          <tbody>
            <tr v-for="e in received" :key="e.id">
              <td>{{ e.file_name }}</td><td>{{ e.requester }}</td><td>{{ date(e.expires_at) }}</td>
              <td>{{ e.downloaded }} / {{ e.max_downloads }}</td>
              <td><a class="dl" :href="link(e)" target="_blank" rel="noopener" @click="later">반출구에서 받기</a></td>
            </tr>
          </tbody>
        </table>
        <p v-else class="empty">받을 수 있는 반출 파일이 없습니다.</p>
      </div>
    </section>
  </div>
</template>

<style scoped>
.stamp { display: inline-block; margin-right: 6px; padding: 1px 8px; border: 1.5px dashed var(--line); border-radius: 4px; font-size: 12.5px; color: var(--muted); }
.stamp.got { border: 1.5px solid var(--exit); color: var(--exit); font-weight: 700; }
.dl { display: inline-block; background: var(--exit); color: #fff; padding: 6px 12px; border-radius: 6px; font-weight: 600; text-decoration: none; white-space: nowrap; }
</style>
