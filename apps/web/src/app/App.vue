<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, shallowRef, useId, watch } from 'vue'
import { createPm01Client, type Pm01Appointment } from '../identity/pm01'
import { createPm01Session, type BrowserSession, type Pm01SessionState } from '../identity/pm01-session'

// Reserved for the future verified identity adapter. This page does not connect to an IdP.
const props = defineProps<{ signIn?: () => Promise<BrowserSession | null> }>()
const id = useId()
const panel = ref<HTMLElement | null>(null)
const statusLine = ref<HTMLElement | null>(null)

type Ready = Extract<Pm01SessionState, { kind: 'ready' }>
const state = shallowRef<Pm01SessionState>({ kind: 'signed-out' })
const choice = shallowRef<{ snapshot: Ready; appointment: Pm01Appointment } | null>(null)
const signingIn = ref(false)
const signInNotice = ref('')
let session: ReturnType<typeof createPm01Session> | undefined
let pageActive = false
let generation = 0

const ready = computed(() => state.value.kind === 'ready' ? state.value : null)
const alternatives = computed(() => {
  const profile = ready.value?.profile
  if (!profile) return []
  const currentId = profile.context?.appointmentId.toLowerCase()
  return profile.appointments.filter(item => item.appointmentId.toLowerCase() !== currentId)
})
const chosen = computed(() => {
  const selection = choice.value
  return selection && selection.snapshot === ready.value ? selection.appointment : undefined
})
const busy = computed(() => state.value.kind === 'loading' || state.value.kind === 'switching')
const sessionControls = computed(() => busy.value || state.value.kind === 'ready' || state.value.kind === 'error')
const statusText = computed(() => {
  if (!props.signIn) return '登录尚未配置'
  if (signingIn.value) return '正在等待可信登录入口。'
  const current = state.value
  switch (current.kind) {
    case 'signed-out': return signInNotice.value || '尚未开始本页会话。'
    case 'expired': return '会话已失效，请重新登录。'
    case 'loading': return '正在从服务端读取任职信息。'
    case 'switching': return '正在提交任职选择并等待服务端复核。'
    case 'error': return current.message
    case 'ready': return current.message || '已读取服务端确认的任职信息。'
  }
})

function resetSession() {
  // Invalidate the adapter Promise before ending the controller, even if nothing has started yet.
  generation++
  const previous = session
  session = undefined
  signingIn.value = false
  signInNotice.value = ''
  choice.value = null
  state.value = { kind: 'signed-out' }
  previous?.end()
}

function focusStatus() {
  statusLine.value?.focus()
}

function isCurrent(expected: number) {
  return pageActive && generation === expected
}

function handleUnexpectedFailure(expected: number) {
  if (!isCurrent(expected)) return
  resetSession()
  signInNotice.value = '本页会话无法继续，请重新登录。'
}

async function beginSignIn() {
  const entry = props.signIn
  if (!pageActive || !entry || signingIn.value || sessionControls.value) return
  resetSession()
  const expected = generation
  signingIn.value = true
  focusStatus()
  try {
    const verified = await entry()
    if (!isCurrent(expected) || props.signIn !== entry) return
    signingIn.value = false
    if (!verified) {
      signInNotice.value = '未取得登录会话，可重新尝试。'
      return
    }
    session = createPm01Session(createPm01Client(), next => {
      if (!isCurrent(expected)) return
      choice.value = null
      state.value = next
      if (next.kind === 'expired') {
        session = undefined
        if (panel.value?.contains(document.activeElement)) focusStatus()
      }
    })
    void session.start(verified).catch(() => handleUnexpectedFailure(expected))
  } catch {
    if (!isCurrent(expected)) return
    resetSession()
    signInNotice.value = '登录暂不可用，请重试。'
  }
}

function endFromUi() {
  focusStatus()
  const wasSigningIn = signingIn.value
  resetSession()
  signInNotice.value = wasSigningIn ? '本页已停止等待登录。' : '本页会话已结束。'
}

function refreshProfile() {
  if (!pageActive || busy.value || !sessionControls.value) return
  checkExpiry()
  const active = session
  if (!active) return
  const expected = generation
  focusStatus()
  void active.refresh().catch(() => handleUnexpectedFailure(expected))
}

function chooseAppointment(appointment: Pm01Appointment) {
  if (!pageActive || !session) return
  checkExpiry()
  const snapshot = ready.value
  // Reject events from an older rendered list rather than trusting a restored input value.
  if (snapshot && alternatives.value.includes(appointment)) choice.value = { snapshot, appointment }
}

function confirmAppointment() {
  if (!pageActive || busy.value) return
  checkExpiry()
  const active = session
  const appointment = chosen.value
  if (!active || !appointment || !alternatives.value.includes(appointment)) return
  const expected = generation
  choice.value = null
  focusStatus()
  // The controller synchronously retires the ready snapshot and publishes switching.
  void active.select(appointment.appointmentId).catch(() => handleUnexpectedFailure(expected))
}

function checkExpiry() {
  if (pageActive) session?.checkExpiry()
}

function leavePage() {
  pageActive = false
  // A page restored from the back-forward cache must not flash the previous DOM.
  if (panel.value) panel.value.hidden = true
  resetSession()
}

function revealAfterUpdate() {
  const expected = generation
  void nextTick(() => {
    if (isCurrent(expected) && panel.value) panel.value.hidden = false
  })
}

function showPage() {
  pageActive = true
  checkExpiry()
  revealAfterUpdate()
}

// Removing or replacing the trusted entry must not retain its prior session or pending login.
watch(() => props.signIn, () => {
  resetSession()
  if (pageActive) revealAfterUpdate()
}, { flush: 'sync' })
onMounted(() => {
  showPage()
  window.addEventListener('pagehide', leavePage)
  window.addEventListener('pageshow', showPage)
  window.addEventListener('focus', checkExpiry)
  document.addEventListener('visibilitychange', checkExpiry)
})
onBeforeUnmount(() => {
  leavePage()
  window.removeEventListener('pagehide', leavePage)
  window.removeEventListener('pageshow', showPage)
  window.removeEventListener('focus', checkExpiry)
  document.removeEventListener('visibilitychange', checkExpiry)
})

// Stage 02-C is a separate, unauthenticated service-health probe.
const health = ref('未检测')
async function checkHealth() {
  if (health.value === '检测中') return
  health.value = '检测中'
  try {
    const response = await fetch('/api/lab/health', {
      signal: AbortSignal.timeout(3000), mode: 'same-origin', credentials: 'omit', cache: 'no-store', redirect: 'error',
    })
    if (!response.ok) throw new Error('Unavailable')
    const result = await response.json()
    health.value = result.status === 'ok' && result.mode === 'stage02c-synthetic' ? 'OA API 已联通' : '响应契约异常'
  } catch { health.value = 'OA API 未就绪' }
}
</script>

<template>
  <main>
    <header class="page-header">
      <p class="eyebrow">智能 OA · PM-01</p>
      <h1>登录与当前任职</h1>
      <p>本页仅处理登录入口和任职上下文，不提供业务入口。</p>
    </header>

    <section ref="panel" class="card" :aria-labelledby="`${id}-session-title`">
      <h2 :id="`${id}-session-title`">个人会话</h2>
      <p ref="statusLine" class="status" role="status" aria-atomic="true" tabindex="-1">{{ statusText }}</p>
      <div v-if="signIn" class="actions">
        <button v-if="!signingIn && !sessionControls" type="button" class="primary" @click="beginSignIn">
          {{ state.kind === 'expired' ? '重新登录' : '通过可信入口登录' }}
        </button>
        <button v-if="sessionControls" type="button" :disabled="busy" @click="refreshProfile">刷新任职</button>
        <button v-if="signingIn || sessionControls" type="button" :aria-describedby="`${id}-end-help`" @click="endFromUi">
          {{ signingIn ? '取消本页登录' : '结束本页会话' }}
        </button>
      </div>
      <p v-if="signingIn || sessionControls" :id="`${id}-end-help`" class="muted">此操作只清理本页会话或停止等待，不会注销身份提供方的会话。</p>

      <template v-if="ready">
        <section class="context" :aria-labelledby="`${id}-context-title`">
          <h3 :id="`${id}-context-title`">当前任职</h3>
          <dl v-if="ready.profile.context" class="context-details">
            <div><dt>公司</dt><dd><bdi>{{ ready.profile.context.companyName }}</bdi></dd></div>
            <div><dt>部门</dt><dd><bdi>{{ ready.profile.context.departmentName }}</bdi></dd></div>
            <div><dt>岗位</dt><dd><bdi>{{ ready.profile.context.positionName }}</bdi></dd></div>
            <div><dt>任职类型</dt><dd>{{ ready.profile.context.primary ? '主岗' : '兼岗' }}</dd></div>
          </dl>
          <p v-else>尚无服务端确认的当前任职。</p>
        </section>

        <p class="muted">列表仅展示服务端返回的任职。任职可见不代表可以切换，也不代表拥有业务权限。</p>
        <fieldset v-if="alternatives.length" :aria-describedby="`${id}-choice-help`">
          <legend>{{ ready.profile.context ? '选择其他任职' : '选择任职' }}</legend>
          <p :id="`${id}-choice-help`" class="muted">请选择一项，再按「确认任职」。仅选择列表项不会提交。</p>
          <div class="choices">
            <label v-for="appointment in alternatives" :key="appointment.appointmentId" class="choice">
              <input type="radio" :name="`${id}-appointment`" :checked="chosen === appointment" @change="chooseAppointment(appointment)">
              <span>
                <strong><bdi>{{ appointment.positionName }}</bdi> · {{ appointment.primary ? '主岗' : '兼岗' }}</strong>
                <span class="choice-detail">公司：<bdi>{{ appointment.companyName }}</bdi>　部门：<bdi>{{ appointment.departmentName }}</bdi></span>
              </span>
            </label>
          </div>
          <button type="button" class="primary" :disabled="!chosen" :aria-describedby="`${id}-choice-help`" @click="confirmAppointment">
            确认任职
          </button>
        </fieldset>
        <p v-else>{{ ready.profile.context ? '没有其他可显示的任职。' : '暂无可显示的任职，请刷新或联系管理员。' }}</p>
      </template>
    </section>

    <details class="card health">
      <summary>Stage 02-C 工程健康预检（非身份检查）</summary>
      <p class="muted">仅检测合成环境的 OA API 连通性，不用于身份认证、会话检查或权限判断。</p>
      <button type="button" :disabled="health === '检测中'" @click="checkHealth">检测 OA API</button>
      <p role="status" aria-atomic="true">{{ health }}</p>
    </details>
  </main>
</template>

<style scoped>
:global(body) { margin: 0; background: #f4f7fa; }
main {
  box-sizing: border-box; max-width: 46rem; margin-inline: auto; padding: clamp(1rem, 4vw, 2rem);
  color: #17263b; font: 1rem/1.55 system-ui, sans-serif; overflow-wrap: anywhere;
}
h1, h2, h3, p, dl { margin: 0; }
h1 { font-size: clamp(1.5rem, 4vw, 2rem); }
h2, h3, legend { font-size: 1.125rem; }
.page-header { display: grid; gap: .375rem; margin-block-end: 1.25rem; }
.eyebrow { color: #2563a9; font-size: .875rem; font-weight: 700; }
.card { padding: clamp(1rem, 4vw, 1.5rem); background: #fff; border: 1px solid #dde5ed; border-radius: .625rem; }
.card > * + *, .context > * + * { margin-block-start: .75rem; }
.health { margin-block-start: 1rem; }
summary { min-height: 2rem; font-weight: 650; cursor: pointer; }
.muted { color: #526275; }
.status { padding: .625rem .75rem; background: #eef4fb; border-radius: .375rem; }
.actions { display: flex; flex-wrap: wrap; gap: .625rem; }
button {
  min-height: 2.75rem; padding: .5rem .875rem; color: #17263b; background: #fff;
  border: 1px solid #8295ac; border-radius: .375rem; font: inherit; cursor: pointer;
}
button.primary { color: #fff; background: #2563b9; border-color: #2563b9; }
button:disabled { color: #526275; background: #eef1f5; border-color: #bcc9d7; cursor: not-allowed; }
:where(button, input, summary):focus-visible, .status:focus { outline: 2px solid #154985; outline-offset: 3px; }
.context { padding-block: .875rem; border-block: 1px solid #dde5ed; }
.context-details { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: .5rem 1rem; }
dt { color: #526275; font-size: .875rem; }
dd { margin: 0; }
fieldset { min-inline-size: 0; padding: .75rem; border: 1px solid #b5c5d6; border-radius: .5rem; }
legend { padding-inline: .25rem; font-weight: 650; }
.choices { display: grid; gap: .5rem; margin-block: .75rem; }
.choice {
  display: grid; grid-template-columns: auto minmax(0, 1fr); align-items: start; gap: .625rem;
  padding: .625rem; border: 1px solid #b5c5d6; border-radius: .375rem; cursor: pointer;
}
.choice:focus-within { outline: 2px solid #154985; outline-offset: 1px; }
.choice input { margin: .3rem 0 0; accent-color: #2563b9; }
.choice-detail { display: block; color: #526275; }
@media (max-width: 30rem) {
  .context-details { grid-template-columns: minmax(0, 1fr); }
  .actions { flex-direction: column; }
}
</style>
