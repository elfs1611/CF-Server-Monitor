<template>
  <div class="settings-section">
    <div class="section-title"><span>▸</span> {{ trans.mfaTitle }}</div>
    <p class="mfa-status">
      {{ bound ? '✅ ' + trans.mfaBound : '⚠️ ' + trans.mfaNotBound }}
      <span v-if="bound"> · {{ trans.mfaRecoveryRemaining }}: {{ recoveryRemaining }}</span>
    </p>
    <p v-if="encryptionConfigured === false" class="login-error">{{ trans.mfaEncryptionMissing }}</p>

    <div v-if="recoveryCodes.length" class="mfa-recovery-box">
      <p>{{ trans.mfaRecoveryHint }}</p>
      <div class="mfa-recovery-grid">
        <code v-for="c in recoveryCodes" :key="c">{{ c }}</code>
      </div>
      <button class="btn" @click="recoveryCodes = []">{{ trans.mfaRecoverySaved }}</button>
    </div>

    <template v-else-if="pendingAction">
      <p>{{ trans.mfaCurrentCodeHint }}</p>
      <div class="mfa-action-row">
        <input v-model.trim="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" class="form-input mfa-code" placeholder="123456">
        <button class="btn btn-primary" :disabled="loading" @click="runAction">{{ loading ? '⏳' : trans.confirm || trans.mfaVerify }}</button>
        <button class="btn" :disabled="loading" @click="pendingAction = ''">{{ trans.cancel || '✕' }}</button>
      </div>
      <div v-if="error" class="login-error">{{ error }}</div>
      <template v-if="resetSecret">
        <img v-if="qrDataUrl" :src="qrDataUrl" alt="TOTP QR" class="mfa-qr">
        <p class="mfa-secret">{{ trans.mfaSecretManual }}: <code>{{ resetSecret }}</code></p>
        <p>{{ trans.mfaEnrollHint }}</p>
      </template>
    </template>

    <div v-else class="mfa-action-row">
      <button class="btn" @click="pendingAction = 'reset'">{{ trans.mfaReset }}</button>
      <button class="btn" @click="pendingAction = 'regenerate'">{{ trans.mfaRegenerateRecovery }}</button>
      <button class="btn btn-red" @click="pendingAction = 'unbind'">{{ trans.mfaUnbind }}</button>
    </div>
  </div>
</template>

<script setup>
import { onMounted, ref, watch } from 'vue'
import QRCode from 'qrcode'
import { http } from '../../../utils/http.js'
import { STORAGE } from '../../../utils/constants.js'

const props = defineProps({
  trans: { type: Object, required: true },
  apiIndex: { type: Number, default: 0 },
  active: { type: Boolean, default: false }
})
const emit = defineEmits(['mfa-unbound'])

const bound = ref(false)
const recoveryRemaining = ref(0)
const encryptionConfigured = ref(null)
const pendingAction = ref('')
const code = ref('')
const error = ref('')
const loading = ref(false)
const recoveryCodes = ref([])
const resetSecret = ref('')
const qrDataUrl = ref('')
const resetStage = ref('start') // start -> confirm

const api = (data) => http.postByIndex('/admin/api', data, props.apiIndex, { autoRedirect: false })

const loadStatus = async () => {
  const result = await api({ action: 'mfa_status' })
  if (!result.error && result.data) {
    bound.value = !!result.data.bound
    recoveryRemaining.value = result.data.recovery_remaining ?? 0
    encryptionConfigured.value = result.data.encryption_configured ?? null
  }
}

const runAction = async () => {
  if (loading.value || !code.value) return
  loading.value = true
  error.value = ''
  try {
    if (pendingAction.value === 'unbind') {
      const result = await api({ action: 'mfa_unbind', code: code.value })
      if (result.error) { error.value = props.trans.mfaFailed; return }
      if (result.data?.token) localStorage.setItem(STORAGE.JWT_TOKEN, result.data.token)
      emit('mfa-unbound')
      return
    }
    if (pendingAction.value === 'regenerate') {
      const result = await api({ action: 'mfa_recovery_regenerate', code: code.value })
      if (result.error || !result.data?.recovery_codes) { error.value = props.trans.mfaFailed; return }
      recoveryCodes.value = result.data.recovery_codes
      pendingAction.value = ''
      code.value = ''
      await loadStatus()
      return
    }
    if (pendingAction.value === 'reset') {
      if (resetStage.value === 'start') {
        const result = await api({ action: 'mfa_reset_start', code: code.value })
        if (result.error || !result.data?.secret) { error.value = props.trans.mfaFailed; return }
        resetSecret.value = result.data.secret
        if (result.data.otpauth_url) qrDataUrl.value = await QRCode.toDataURL(result.data.otpauth_url, { width: 220, margin: 1 })
        resetStage.value = 'confirm'
        code.value = ''
        return
      }
      const result = await api({ action: 'mfa_enroll_confirm', code: code.value })
      if (result.error || !result.data?.token) { error.value = props.trans.mfaFailed; return }
      localStorage.setItem(STORAGE.JWT_TOKEN, result.data.token)
      recoveryCodes.value = result.data.recovery_codes || []
      pendingAction.value = ''
      resetSecret.value = ''
      qrDataUrl.value = ''
      resetStage.value = 'start'
      code.value = ''
      await loadStatus()
    }
  } catch (_) {
    error.value = props.trans.mfaFailed
  } finally {
    loading.value = false
  }
}

watch(() => props.active, (v) => { if (v) loadStatus() })
onMounted(loadStatus)
</script>

<style scoped>
.mfa-status { margin: 8px 0; }
.mfa-action-row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-top: 10px; }
.mfa-code { max-width: 160px; text-align: center; letter-spacing: 0.25em; }
.mfa-recovery-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin: 12px 0; }
.mfa-recovery-grid code { background: rgba(127,127,127,0.15); padding: 8px; border-radius: 6px; text-align: center; }
.mfa-qr { display: block; margin: 12px auto; background: #fff; padding: 8px; border-radius: 8px; }
.mfa-secret { text-align: center; word-break: break-all; }
</style>
