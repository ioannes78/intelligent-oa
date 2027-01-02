<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, shallowRef, useId } from 'vue'
import type { Pm01Appointment } from '../identity/pm01'
import { canBeginPm01Login, createPm01PageSession, type OrganizationDirectoryState, type Pm01PageState } from './pm01-page-session'

const id = useId()
const panel = ref<HTMLElement | null>(null)
const statusLine = ref<HTMLElement | null>(null)
const directoryStatus = ref<HTMLElement | null>(null)
const directoryEnabled = import.meta.env.VITE_PM04_ORG_READ_ENABLED === 'true'
const directory = shallowRef<OrganizationDirectoryState>({ kind: 'idle' })
type Ready = Extract<Pm01PageState, { kind: 'ready' }>
const choice = shallowRef<{ snapshot: Ready; appointment: Pm01Appointment } | null>(null)
let pageActive = false
const session = createPm01PageSession(import.meta.env.VITE_PM01_WEB_SESSION_ENABLED === 'true', next => {
  choice.value = null
  state.value = next
  if (next.kind === 'expired' && panel.value?.contains(document.activeElement)) focusStatus()
}, directoryEnabled ? { notify: next => { directory.value = next } } : undefined,
import.meta.env.VITE_PM01_STEP_UP_ISSUER)
const state = shallowRef<Pm01PageState>(session.state)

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
const sessionControls = computed(() => state.value.kind === 'ready' || state.value.kind === 'error')
const mayLogIn = computed(() => canBeginPm01Login(state.value))
const mayStepUp = computed(() => state.value.kind === 'error' && session.canStepUp())
const directoryMessage = computed(() => {
  const current = directory.value
  switch (current.kind) {
    case 'idle': return ''
    case 'loading': return '正在读取组织目录。'
    case 'ready': return current.items.length ? `本页 ${current.items.length} 项。` : '当前没有可显示的组织。'
    case 'denied': return '当前任职无法读取组织目录。'
    case 'unavailable': return '暂时无法读取组织目录，请从首页重试。'
  }
})
const statusText = computed(() => {
  const current = state.value
  switch (current.kind) {
    case 'disabled': return '登录尚未配置。此环境无法登录或选择任职。'
    case 'checking': return '正在向服务器核对本地会话。'
    case 'signed-out': return '本页未确认登录，请通过可信入口登录。'
    case 'metadata-error': return '暂时无法核对本页会话，请通过可信入口登录。'
    case 'redirecting': return '正在前往可信登录入口。'
    case 'step-up-pending': return '正在前往身份提供方进行额外验证。'
    case 'expired': return '本页会话已失效，请重新登录。'
    case 'loading': return '正在从服务端读取任职信息。'
    case 'switching': return '正在提交任职选择并等待服务端复核。'
    case 'error': return current.message
    case 'ready': return current.message || '已读取服务端确认的任职信息。'
    case 'logout-pending': return '已隐藏任职，正在等待服务器确认本地注销。'
    case 'logout-confirmed': return '服务器已确认本地注销；未确认身份提供方会话退出或令牌撤销。'
    case 'logout-unconfirmed': return '已隐藏任职，但无法确认服务器已注销本地会话。不会自动重试。'
  }
})

function focusStatus() {
  statusLine.value?.focus()
}

function beginSignIn() {
  focusStatus()
  session.beginLogin()
}

function logoutFromUi() {
  focusStatus()
  void session.logout()
}

function refreshProfile() {
  focusStatus()
  void session.refresh()
}

function readOrganizations(nextPage = false) {
  if (!pageActive) return
  directoryStatus.value?.focus()
  void session.readOrganizations(nextPage)
}

function chooseAppointment(appointment: Pm01Appointment) {
  if (!pageActive) return
  session.checkExpiry()
  const snapshot = ready.value
  // Reject events from an older rendered list rather than trusting a restored input value.
  if (snapshot && alternatives.value.includes(appointment)) choice.value = { snapshot, appointment }
}

function confirmAppointment() {
  if (!pageActive) return
  session.checkExpiry()
  const appointment = chosen.value
  if (!appointment || !alternatives.value.includes(appointment)) return
  choice.value = null
  focusStatus()
  // The controller synchronously retires the ready snapshot and publishes switching.
  void session.select(appointment.appointmentId)
}

function leavePage() {
  pageActive = false
  // Do not flash the previous DOM if restored from the back-forward cache.
  if (panel.value) panel.value.hidden = true
  session.deactivate()
}

function showPage() {
  pageActive = true
  void session.activate()
  void nextTick(() => {
    if (pageActive && panel.value) panel.value.hidden = false
  })
}

onMounted(() => {
  showPage()
  window.addEventListener('pagehide', leavePage)
  window.addEventListener('pageshow', showPage)
  window.addEventListener('focus', session.checkExpiry)
  document.addEventListener('visibilitychange', session.checkExpiry)
})
onBeforeUnmount(() => {
  leavePage()
  window.removeEventListener('pagehide', leavePage)
  window.removeEventListener('pageshow', showPage)
  window.removeEventListener('focus', session.checkExpiry)
  document.removeEventListener('visibilitychange', session.checkExpiry)
})
</script>

<template>
  <main>
    <header class="page-header">
      <p class="eyebrow">智能 OA · PM-01</p>
      <h1>登录与当前任职</h1>
      <p>通过可信入口登录后，可查看当前任职。</p>
    </header>

    <section ref="panel" class="card" :aria-labelledby="`${id}-session-title`">
      <h2 :id="`${id}-session-title`">个人会话</h2>
      <p ref="statusLine" class="status" role="status" aria-atomic="true" tabindex="-1">{{ statusText }}</p>
      <div v-if="mayLogIn || sessionControls" class="actions">
        <button v-if="mayLogIn" type="button" class="primary" @click="beginSignIn">
          {{ state.kind === 'expired' ? '重新登录' : '通过可信入口登录' }}
        </button>
        <button v-if="mayStepUp" type="button" class="primary" @click="session.beginStepUp()">前往身份提供方补做验证</button>
        <button v-if="sessionControls" type="button" @click="refreshProfile">刷新任职</button>
        <button v-if="sessionControls" type="button" :aria-describedby="`${id}-end-help`" @click="logoutFromUi">注销本地会话</button>
      </div>
      <p v-if="sessionControls" :id="`${id}-end-help`" class="muted">本地注销不会确认身份提供方会话退出或令牌撤销。</p>

      <template v-if="ready">
        <section class="context" :aria-labelledby="`${id}-context-title`">
          <h3 :id="`${id}-context-title`">当前任职</h3>
          <dl v-if="ready.profile.context" class="context-details">
            <div><dt>公司</dt><dd><bdi>{{ ready.profile.context.companyName }}</bdi></dd></div>
            <div><dt>部门</dt><dd><bdi>{{ ready.profile.context.departmentName }}</bdi></dd></div>
            <div><dt>岗位</dt><dd><bdi>{{ ready.profile.context.positionName }}</bdi></dd></div>
            <div><dt>任职类型</dt><dd>{{ ready.profile.context.primary ? '主岗' : '兼岗' }}</dd></div>
          </dl>
          <p v-else>没有可显示的当前任职。</p>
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

        <section v-if="directoryEnabled && ready.profile.context" class="context directory" :aria-labelledby="`${id}-directory-title`">
          <h3 :id="`${id}-directory-title`">组织目录</h3>
          <p ref="directoryStatus" class="directory-status" role="status" aria-atomic="true" tabindex="-1">{{ directoryMessage }}</p>
          <ul v-if="directory.kind === 'ready' && directory.items.length" class="directory-list">
            <li v-for="item in directory.items" :key="`${item.kind}:${item.id}`">
              <span class="muted">{{ item.kind === 'COMPANY' ? '公司' : '部门' }}</span>
              <bdi>{{ item.name }}</bdi>
            </li>
          </ul>
          <div class="actions">
            <button type="button" :disabled="directory.kind === 'loading'" @click="readOrganizations()">
              {{ directory.kind === 'idle' ? '读取组织目录' : '重新读取首页' }}
            </button>
            <button v-if="directory.kind === 'ready' && directory.cursor" type="button" @click="readOrganizations(true)">下一页</button>
          </div>
        </section>
      </template>
    </section>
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
.muted { color: #526275; }
.status { padding: .625rem .75rem; background: #eef4fb; border-radius: .375rem; }
.actions { display: flex; flex-wrap: wrap; gap: .625rem; }
button {
  min-height: 2.75rem; padding: .5rem .875rem; color: #17263b; background: #fff;
  border: 1px solid #8295ac; border-radius: .375rem; font: inherit; cursor: pointer;
}
button.primary { color: #fff; background: #2563b9; border-color: #2563b9; }
button:disabled { color: #526275; background: #eef1f5; border-color: #bcc9d7; cursor: not-allowed; }
:where(button, input):focus-visible, .status:focus, .directory-status:focus { outline: 2px solid #154985; outline-offset: 3px; }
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
.directory { border-block-end: 0; }
.directory-status:empty:not(:focus) { margin: 0; }
.directory-list { margin: 0; padding: 0; list-style: none; }
.directory-list li { display: grid; grid-template-columns: 4rem minmax(0, 1fr); gap: .5rem; padding: .5rem 0; border-block-end: 1px solid #dde5ed; }
@media (max-width: 30rem) {
  .context-details { grid-template-columns: minmax(0, 1fr); }
  .actions { flex-direction: column; }
  .directory-list li { grid-template-columns: minmax(0, 1fr); gap: .125rem; }
}
</style>
