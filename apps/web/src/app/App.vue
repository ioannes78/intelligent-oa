<script setup lang="ts">
import { ref } from 'vue'
const state = ref('未检测')
async function check() {
  state.value = '检测中'
  try {
    const response = await fetch('/api/lab/health', {signal: AbortSignal.timeout(3000)})
    if (!response.ok) throw new Error('Unavailable')
    const result = await response.json()
    state.value = result.status === 'ok' && result.mode === 'stage02c-synthetic' ? 'OA API 已联通' : '响应契约异常'
  } catch { state.value = 'OA API 未就绪' }
}
</script>
<template><main><h1>智能 OA 工程预检</h1><p>仅用于 Stage 02-C 技术验证，未启用业务操作。</p><button type="button" @click="check">检测 OA API</button><p role="status">{{ state }}</p></main></template>
<style scoped>main{max-width:44rem;margin:3rem auto;padding:1.5rem;font-family:system-ui,sans-serif;color:#17243a}button{padding:.65rem 1rem;border:0;border-radius:.4rem;background:#1d4ed8;color:white;cursor:pointer}</style>
