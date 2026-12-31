import { reactive } from 'vue'

// 화면 위쪽에 잠깐 뜨는 알림. 거부된 요청은 사유와 함께 눈에 띄게 보여 준다.
export const notice = reactive({ text: '', kind: 'ok', timer: null })

export function say(text, kind = 'ok') {
  notice.text = text
  notice.kind = kind
  clearTimeout(notice.timer)
  notice.timer = setTimeout(() => (notice.text = ''), kind === 'deny' ? 6000 : 3000)
}

export async function api(method, path, body) {
  const opt = { method, headers: { 'X-Requested-With': 'pft-ui' }, credentials: 'same-origin' }
  if (body instanceof FormData) opt.body = body
  else if (body !== undefined) {
    opt.headers['Content-Type'] = 'application/json'
    opt.body = JSON.stringify(body)
  }
  const r = await fetch(path, opt)
  if (!r.ok) {
    let msg = `요청 실패 (${r.status})`
    try {
      msg = (await r.json()).error || msg
    } catch {}
    const e = new Error(msg)
    e.status = r.status
    throw e
  }
  return r
}

export const get = async (path) => (await api('GET', path)).json()

// 실패하면 사유를 알림으로 띄우고 undefined 를 돌려준다.
export async function attempt(fn, okText) {
  try {
    const v = await fn()
    if (okText) say(okText)
    return v ?? true
  } catch (e) {
    say((e.status === 403 ? '거부됨: ' : '') + e.message, 'deny')
  }
}

export const FILE_STATUS = { SCANNING: '검사 중', ACTIVE: '정상', REJECTED: '반려·격리', HOLD: '검사 보류', DELETED: '삭제됨' }
export const EXPORT_STATUS = {
  SCANNING: '검사 중', HOLD: '검사 보류', PENDING_APPROVAL: '결재 대기', DRM: '잠금 처리 중', DRM_FAILED: '잠금 실패',
  RELEASED: '반출됨', REJECTED: '반려', REVOKED: '회수됨', EXPIRED: '만료',
}
export const PERM = { view: '열람', edit: '편집', download: '다운로드', share: '공유', export: '반출 신청' }
export const ZONE = { internal: '사내망', rbs: '지정 장소(RBS)', external: '사외' }

export const date = (sec) => new Date(sec * 1000).toLocaleString('ko-KR', { dateStyle: 'short', timeStyle: 'short' })
export const inDays = (n) => new Date(Date.now() + n * 86400000).toISOString()
