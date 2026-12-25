<template>
  <div class="login-overlay">
    <div class="login-container mfa-container">
      <div class="login-header"><div class="login-icon">🛡️</div></div>
      <h3 class="mfa-title">{{ mode === 'enroll' ? trans.mfaEnrollTitle : trans.mfaVerifyTitle }}</h3>

      <template v-if="recoveryCodes.length">
        <p class="mfa-hint">{{ trans.mfaRecoveryHint }}</p>
        <div class="mfa-recovery-grid">
          <code v-for="code in recoveryCodes" :key="code">{{ code }}</code>
        </div>
        <button class="login-btn" @click="$emit('done')">{{ trans.mfaRecoverySaved }}</button>
      </template>

      <template v-else-if="mode === 'enroll'">
        <p class="mfa-hint">{{ trans.mfaEnrollHint }}</p>
        <p v-if="encryptionMissing" class="login-error">{{ trans.mfaEncryptionMissing }}</p>
        <template v-else>
          <img v-if="qrDataUrl" :src="qrDataUrl" alt="TOTP QR" class="mfa-qr">
          <p v-if="secret" class="mfa-secret">{{ trans.mfaSecretManual }}: <code>{{ secret }}</code></p>
          <form @submit.prevent="confirmEnroll">
            <div class="login-form-group last">
              <label class="login-label">{{ trans.mfaCode }}</label>
              <input v-model.trim="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" required class="login-input mfa-code-input" placeholder="123456">
            </div>
            <div v-if="error" class="login-error">{{ error }}</div>
            <button type="submit" class="login-btn" :disabled="loading || !secret">{{ loading ? '⏳' : trans.mfaConfirmBind }}</button>
          </form>
        </template>
      </template>

      <template v-else>
        <p class="mfa-hint">{{ trans.mfaVerifyHint }}</p>
        <form @submit.prevent="verify">
          <div class="login-form-group last">
            <label class="login-label">{{ trans.mfaCode }}</label>
            <input v-model.trim="code" autocomplete="one-time-code" required class="login-input mfa-code-input" placeholder="123456">
          </div>
          <div v-if="error" class="login-error">{{ error }}</div>
          <button type="submit" class="login-btn" :disabled="loading">{{ loading ? '⏳' : trans.mfaVerify }}</button>
        </form>
      </template>

      <button type="button" class="login-btn mfa-logout-btn" @click="$emit('logout')">{{ trans.logout }}</button>
    </div>
    <Footer />
  </div>
</template>

<script setup>
import { onMounted, ref } from 'vue'
import QRCode from 'qrcode'
import Footer from '../../../components/Footer.vue'
import { http } from '../../../utils/http.js'
import { STORAGE } from '../../../utils/constants.js'

const props = defineProps({
  trans: { type: Object, required: true },
  mode: { type: String, required: true }, // 'enroll' | 'verify'
  apiIndex: { type: Number, default: 0 }
})
const emit = defineEmits(['done', 'logout'])

const code = ref('')
const error = ref('')
const loading = ref(false)
const secret = ref('')
const qrDataUrl = ref('')
const encryptionMissing = ref(false)
const recoveryCodes = ref([])

const api = (data) => http.postByIndex('/admin/api', data, props.apiIndex, { autoRedirect: false })

const mapError = (result) => {
  const msg = result?.data?.error || result?.error || ''
  if (String(msg).includes('RateLimited') || result?.status === 429) return props.trans.mfaRateLimited
  if (String(msg).includes('encryptionKeyNotConfigured')) { encryptionMissing.value = true; return props.trans.mfaEncryptionMissing }
  return props.trans.mfaFailed
}

const startEnroll = async () => {
  loading.value = true
  try {
    const result = await api({ action: 'mfa_enroll_start' })
    if (result.error || !result.data?.secret) { error.value = mapError(result); return }
    secret.value = result.data.secret
    if (result.data.otpauth_url) {
      qrDataUrl.value = await QRCode.toDataURL(result.data.otpauth_url, { width: 220, margin: 1 })
    }
  } catch (_) {
    error.value = props.trans.mfaFailed
  } finally {
    loading.value = false
  }
}

const confirmEnroll = async () => {
  if (loading.value) return
  loading.value = true
  error.value = ''
  try {
    const result = await api({ action: 'mfa_enroll_confirm', code: code.value })
    if (result.error || !result.data?.token) { error.value = mapError(result); return }
    localStorage.setItem(STORAGE.JWT_TOKEN, result.data.token)
    code.value = ''
    if (Array.isArray(result.data.recovery_codes) && result.data.recovery_codes.length) {
      recoveryCodes.value = result.data.recovery_codes
    } else {
      emit('done')
    }
  } catch (_) {
    error.value = props.trans.mfaFailed
  } finally {
    loading.value = false
  }
}

const verify = async () => {
  if (loading.value) return
  loading.value = true
  error.value = ''
  try {
    const result = await api({ action: 'mfa_verify', code: code.value })
    if (result.error || !result.data?.token) { error.value = mapError(result); return }
    localStorage.setItem(STORAGE.JWT_TOKEN, result.data.token)
    code.value = ''
    emit('done')
  } catch (_) {
    error.value = props.trans.mfaFailed
  } finally {
    loading.value = false
  }
}

onMounted(() => {
  if (props.mode === 'enroll') startEnroll()
})
</script>

<style scoped>
.mfa-container { max-width: 420px; }
.mfa-title { text-align: center; margin: 0 0 8px; }
.mfa-hint { opacity: 0.85; font-size: 0.92em; line-height: 1.5; }
.mfa-qr { display: block; margin: 12px auto; background: #fff; padding: 8px; border-radius: 8px; }
.mfa-secret { text-align: center; word-break: break-all; font-size: 0.9em; }
.mfa-code-input { text-align: center; letter-spacing: 0.3em; font-size: 1.2em; }
.mfa-recovery-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin: 14px 0; }
.mfa-recovery-grid code { background: rgba(127,127,127,0.15); padding: 8px; border-radius: 6px; text-align: center; }
.mfa-logout-btn { margin-top: 10px; background: transparent; color: inherit; border: 1px solid currentColor; }
</style>
