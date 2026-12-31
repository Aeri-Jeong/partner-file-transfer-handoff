<script setup>
import { ref, computed } from 'vue'
import { api, attempt, get } from '../api'

const props = defineProps({ config: Object })
const emit = defineEmits(['entered'])

const form = ref({ id: '', password: '', otp: '', external: false })
const busy = ref(false)

async function login(q) {
  busy.value = true
  const r = await attempt(async () => (await api('POST', q.external ? '/export-login' : '/login', q)).json())
  busy.value = false
  if (r && r !== true) emit('entered', r)
}

// 시연 모드: 계정을 누르면 바로 들어간다. OTP 는 서버가 알려 준다(운영에서는 인증 앱).
async function demoLogin(account, external) {
  const q = { id: account.id, password: 'dev-password', otp: '', external }
  if (account.type === 'partner') q.otp = (await get('/demo/otp?id=' + account.id)).otp
  await login(q)
}

const HINT = {
  owner: '파일을 올리고, 협력사에 공유하고, 반출을 신청합니다',
  boss: '반출 신청을 승인하거나 반려합니다',
  auditor: '모든 이력과 격리된 파일을 봅니다',
  akim: '공유받은 파일을 보고, 반출 파일을 받습니다',
  bpark: '다른 협력사입니다. 알파설비 파일이 보이지 않는 것을 확인합니다',
}
const employees = computed(() => (props.config.accounts || []).filter((a) => a.type === 'employee'))
const partners = computed(() => (props.config.accounts || []).filter((a) => a.type === 'partner'))
</script>

<template>
  <div class="wrap">
    <div class="head">
      <h1>협력사 파일 수발신</h1>
      <p class="muted">임직원과 협력사가 같은 주소로 들어옵니다. 누구인지, 어디서 접속했는지에 따라 할 수 있는 일이 달라집니다.</p>
    </div>

    <section v-if="config.demo" class="card stack">
      <div class="spread">
        <h2>시연 계정으로 들어가기</h2>
        <span class="pill wait">시연 모드</span>
      </div>
      <div class="cols">
        <div class="stack">
          <h3 class="muted">임직원 · 사내망</h3>
          <button v-for="a in employees" :key="a.id" class="acct" :disabled="busy" @click="demoLogin(a, false)">
            <strong>{{ a.name }}</strong>
            <span class="muted small">{{ HINT[a.id] }}</span>
          </button>
        </div>
        <div class="stack">
          <h3 class="muted">협력사</h3>
          <div v-for="a in partners" :key="a.id" class="acct static">
            <strong>{{ a.name }} <span class="pill exit">{{ a.partner }}</span></strong>
            <span class="muted small">{{ HINT[a.id] }}</span>
            <div class="row">
              <button :disabled="busy" @click="demoLogin(a, false)">지정 장소(RBS)에서 접속</button>
              <button :disabled="busy" @click="demoLogin(a, true)">사외에서 접속</button>
            </div>
          </div>
        </div>
      </div>
    </section>

    <form class="card stack" @submit.prevent="login(form)">
      <h2>로그인</h2>
      <div class="row end">
        <label class="grow">계정 <input id="login-id" v-model="form.id" autocomplete="username" required /></label>
        <label class="grow">비밀번호 <input id="login-pw" v-model="form.password" type="password" autocomplete="current-password" required /></label>
        <label class="otp">OTP (협력사) <input id="login-otp" v-model="form.otp" inputmode="numeric" maxlength="6" /></label>
      </div>
      <div class="spread">
        <label class="check"><input id="login-ext" v-model="form.external" type="checkbox" /> 사외에서 반출 파일만 받기</label>
        <button class="primary" :disabled="busy">로그인</button>
      </div>
    </form>
  </div>
</template>

<style scoped>
.wrap { max-width: 860px; margin: 0 auto; padding: 48px 20px; display: grid; gap: 20px; }
.head { display: grid; gap: 8px; max-width: 40em; }
.cols { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 20px; }
.acct { display: grid; gap: 4px; text-align: left; padding: 12px 14px; white-space: normal; border-radius: 8px; }
.acct.static { border: 1px solid var(--line); gap: 8px; }
.otp { width: 130px; }
.check { display: flex; align-items: center; gap: 8px; font-size: 14px; color: var(--ink); }
</style>
