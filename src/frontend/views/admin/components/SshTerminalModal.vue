<template>
  <div class="modal-overlay active ssh-overlay" @click.self="close">
    <div class="modal-dialog ssh-modal">
      <div class="modal-header">
        <span>🖥️ {{ trans.sshTerminal }} — {{ server?.name || server?.id }}</span>
        <span class="ssh-status" :class="statusClass">{{ statusText }}</span>
        <button class="btn btn-icon" @click="close">✕</button>
      </div>

      <div v-if="showConfig" class="ssh-config">
        <h4>{{ trans.sshConfigTitle }}</h4>
        <p v-if="!hasConfig" class="ssh-hint">{{ trans.sshNoConfig }}</p>
        <div class="ssh-grid">
          <label>{{ trans.sshHost }}<input v-model.trim="form.host" class="form-input" placeholder="203.0.113.10 / host.example.com"></label>
          <label>{{ trans.sshPort }}<input v-model.number="form.port" type="number" min="1" max="65535" class="form-input"></label>
          <label>{{ trans.sshUsername }}<input v-model.trim="form.username" class="form-input" placeholder="root"></label>
          <label>{{ trans.sshAuthMethod }}
            <select v-model="form.auth_method" class="form-input">
              <option value="password">{{ trans.sshAuthPassword }}</option>
              <option value="privatekey">{{ trans.sshAuthPrivateKey }}</option>
            </select>
          </label>
        </div>
        <label v-if="form.auth_method === 'password'" class="ssh-block">{{ trans.sshPassword }}
          <input v-model="form.password" type="password" autocomplete="off" class="form-input" :placeholder="hasPassword ? trans.sshConfiguredHint : ''">
        </label>
        <label v-else class="ssh-block">{{ trans.sshPrivateKey }}
          <textarea v-model="form.private_key" rows="6" autocomplete="off" class="form-input ssh-key" :placeholder="hasPrivateKey ? trans.sshConfiguredHint : '-----BEGIN OPENSSH PRIVATE KEY-----'"></textarea>
        </label>
        <div v-if="error" class="login-error">{{ error }}</div>
        <div class="ssh-actions">
          <button class="btn btn-primary" :disabled="loading" @click="saveAndConnect">{{ loading ? '⏳' : trans.sshSaveAndConnect }}</button>
          <button v-if="hasConfig" class="btn" @click="showConfig = false; connect()">{{ trans.sshConnect }}</button>
        </div>
      </div>

      <div v-else class="ssh-term-wrap">
        <div ref="termEl" class="ssh-term"></div>
        <div v-if="hostKeyPrompt" class="ssh-hostkey">
          <h4>{{ trans.sshHostKeyTitle }}</h4>
          <p v-if="hostKeyPrompt.changed" class="login-error">{{ trans.sshHostKeyChanged }}</p>
          <p>{{ trans.sshHostKeyHint }}</p>
          <p><code>{{ hostKeyPrompt.host_key_type }} {{ hostKeyPrompt.fingerprint }}</code></p>
          <div class="ssh-actions">
            <button class="btn btn-primary" @click="answerHostKey(true)">{{ trans.sshHostKeyTrust }}</button>
            <button class="btn btn-red" @click="answerHostKey(false)">{{ trans.sshHostKeyReject }}</button>
          </div>
        </div>
        <div class="ssh-actions">
          <button v-if="!connected" class="btn btn-primary" :disabled="loading" @click="connect">{{ trans.sshConnect }}</button>
          <button v-else class="btn btn-red" @click="disconnect">{{ trans.sshDisconnect }}</button>
          <button class="btn" @click="disconnect(); showConfig = true">{{ trans.sshEditConfig }}</button>
        </div>
        <div v-if="error" class="login-error">{{ error }}</div>
      </div>
    </div>
  </div>
</template>

<script setup>
import { computed, nextTick, onBeforeUnmount, onMounted, ref } from 'vue'
import { Terminal } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import '@xterm/xterm/css/xterm.css'
import { http } from '../../../utils/http.js'
import { getApiBases } from '../../../utils/config.js'
import { STORAGE } from '../../../utils/constants.js'

const props = defineProps({
  trans: { type: Object, required: true },
  server: { type: Object, required: true },
  apiIndex: { type: Number, default: 0 }
})
const emit = defineEmits(['close'])

const showConfig = ref(false)
const hasConfig = ref(false)
const hasPassword = ref(false)
const hasPrivateKey = ref(false)
const loading = ref(false)
const error = ref('')
const connected = ref(false)
const status = ref('idle') // idle|connecting|connected|disconnected|error
const hostKeyPrompt = ref(null)
const termEl = ref(null)
const form = ref({ host: '', port: 22, username: 'root', auth_method: 'password', password: '', private_key: '' })

let term = null
let fitAddon = null
let ws = null
let pingTimer = null
let resizeObserver = null

const statusText = computed(() => ({
  idle: '', connecting: props.trans.sshConnecting, connected: props.trans.sshConnected,
  disconnected: props.trans.sshDisconnected, error: props.trans.sshError
}[status.value] || ''))
const statusClass = computed(() => status.value === 'connected' ? 'ok' : status.value === 'error' ? 'bad' : '')

const api = (data) => http.postByIndex('/admin/api', data, props.apiIndex, { autoRedirect: false })

const loadConfig = async () => {
  loading.value = true
  try {
    const result = await api({ action: 'ssh_config_get', server_id: props.server.id })
    const cfg = result.data?.config
    if (cfg) {
      hasConfig.value = true
      hasPassword.value = !!cfg.has_password
      hasPrivateKey.value = !!cfg.has_private_key
      form.value.host = cfg.host || ''
      form.value.port = cfg.port || 22
      form.value.username = cfg.username || 'root'
      form.value.auth_method = cfg.auth_method || 'password'
      showConfig.value = false
    } else {
      hasConfig.value = false
      showConfig.value = true
    }
  } catch (_) {
    showConfig.value = true
  } finally {
    loading.value = false
  }
}

const saveAndConnect = async () => {
  loading.value = true
  error.value = ''
  try {
    const payload = {
      action: 'ssh_config_save',
      server_id: props.server.id,
      host: form.value.host,
      port: form.value.port,
      username: form.value.username,
      auth_method: form.value.auth_method
    }
    if (form.value.password) payload.password = form.value.password
    if (form.value.private_key) payload.private_key = form.value.private_key
    const result = await api(payload)
    if (result.error) {
      error.value = result.data?.error || result.error
      return
    }
    form.value.password = ''
    form.value.private_key = ''
    hasConfig.value = true
    showConfig.value = false
    await nextTick()
    connect()
  } catch (e) {
    error.value = String(e?.message || e)
  } finally {
    loading.value = false
  }
}

const b64encode = (bytes) => {
  let bin = ''
  bytes.forEach(b => { bin += String.fromCharCode(b) })
  return btoa(bin)
}
const b64decode = (text) => Uint8Array.from(atob(text), c => c.charCodeAt(0))

const ensureTerm = () => {
  if (term || !termEl.value) return
  term = new Terminal({ cursorBlink: true, fontSize: 14, scrollback: 5000, theme: { background: '#0b0f14' } })
  fitAddon = new FitAddon()
  term.loadAddon(fitAddon)
  term.open(termEl.value)
  fitAddon.fit()
  term.onData((data) => {
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify({ type: 'input', data: b64encode(new TextEncoder().encode(data)) }))
    }
  })
  term.onResize(({ cols, rows }) => {
    if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: 'resize', cols, rows }))
  })
  resizeObserver = new ResizeObserver(() => { try { fitAddon?.fit() } catch (_) {} })
  resizeObserver.observe(termEl.value)
}

const wsUrl = () => {
  const bases = getApiBases()
  let base = window.location.origin
  if (bases.length > 0 && bases[props.apiIndex]) {
    try { base = new URL(bases[props.apiIndex]).origin } catch (_) {}
  }
  const url = new URL('/api/terminal/ws', base)
  url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:'
  url.searchParams.set('server_id', props.server.id)
  const token = localStorage.getItem(STORAGE.JWT_TOKEN)
  if (token && url.host !== window.location.host) url.searchParams.set('token', token)
  return url.toString()
}

const connect = () => {
  disconnect()
  error.value = ''
  hostKeyPrompt.value = null
  status.value = 'connecting'
  ensureTerm()
  term?.reset()
  ws = new WebSocket(wsUrl())
  ws.onopen = () => {
    if (term) ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }))
    pingTimer = setInterval(() => {
      if (ws?.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: 'ping' }))
    }, 30000)
  }
  ws.onmessage = (event) => {
    let msg
    try { msg = JSON.parse(event.data) } catch (_) { return }
    if (msg.type === 'output' && msg.data) {
      term?.write(b64decode(msg.data))
    } else if (msg.type === 'status') {
      if (msg.stage === 'ready' || msg.stage === 'shell_ready' || msg.stage === 'connected') {
        connected.value = true
        status.value = 'connected'
        term?.focus()
      }
      if (msg.message) term?.writeln(`\x1b[90m${msg.message}\x1b[0m`)
    } else if (msg.type === 'hostkey') {
      hostKeyPrompt.value = msg
    } else if (msg.type === 'exit') {
      connected.value = false
      status.value = 'disconnected'
      term?.writeln(`\r\n\x1b[90m[${props.trans.sshDisconnected}${msg.reason ? ': ' + msg.reason : ''}]\x1b[0m`)
    } else if (msg.type === 'error') {
      error.value = msg.message || props.trans.sshError
      status.value = 'error'
    }
  }
  ws.onclose = () => {
    connected.value = false
    if (status.value === 'connecting') status.value = 'error'
    else if (status.value !== 'error') status.value = 'disconnected'
    if (pingTimer) clearInterval(pingTimer)
  }
  ws.onerror = () => { status.value = 'error' }
}

const answerHostKey = (accept) => {
  if (ws?.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: 'hostkey_confirm', accept }))
  hostKeyPrompt.value = null
  if (!accept) disconnect()
}

const disconnect = () => {
  if (pingTimer) clearInterval(pingTimer)
  pingTimer = null
  if (ws) { try { ws.close() } catch (_) {} ws = null }
  connected.value = false
  hostKeyPrompt.value = null
}

const close = () => { disconnect(); emit('close') }

onMounted(async () => {
  await loadConfig()
  if (hasConfig.value) {
    await nextTick()
    connect()
  }
})
onBeforeUnmount(() => {
  disconnect()
  resizeObserver?.disconnect()
  term?.dispose()
})
</script>

<style scoped>
.ssh-overlay { z-index: 1200; }
.ssh-modal { width: min(1100px, 96vw); max-height: 94vh; display: flex; flex-direction: column; }
.modal-header { display: flex; align-items: center; gap: 12px; }
.modal-header .btn { margin-left: auto; }
.ssh-status.ok { color: var(--accent-green, #2ecc71); }
.ssh-status.bad { color: var(--accent-red, #e74c3c); }
.ssh-grid { display: grid; grid-template-columns: 2fr 1fr 1fr 1fr; gap: 12px; }
.ssh-grid label, .ssh-block { display: flex; flex-direction: column; gap: 6px; margin-bottom: 12px; }
.ssh-key { font-family: monospace; font-size: 12px; }
.ssh-actions { display: flex; gap: 8px; margin-top: 12px; flex-wrap: wrap; }
.ssh-term-wrap { display: flex; flex-direction: column; min-height: 0; }
.ssh-term { height: min(65vh, 640px); background: #0b0f14; border-radius: 8px; padding: 6px; }
.ssh-hostkey { border: 1px solid var(--accent-red, #e74c3c); border-radius: 8px; padding: 14px; margin-top: 12px; word-break: break-all; }
@media (max-width: 720px) { .ssh-grid { grid-template-columns: 1fr 1fr; } }
</style>
