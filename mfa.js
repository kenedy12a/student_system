import crypto from 'crypto'

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
const STEP_SECONDS = 30

export function base32Encode(buf) {
    let bits = 0, value = 0, out = ''
    for (const byte of buf) {
        value = (value << 8) | byte
        bits += 8
        while (bits >= 5) {
            out += BASE32[(value >>> (bits - 5)) & 31]
            bits -= 5
        }
    }
    if (bits > 0) out += BASE32[(value << (5 - bits)) & 31]
    return out
}

export function base32Decode(str) {
    const clean = str.replace(/=+$/, '').replace(/\s+/g, '').toUpperCase()
    let bits = 0, value = 0
    const bytes = []
    for (const ch of clean) {
        const idx = BASE32.indexOf(ch)
        if (idx === -1) throw new Error('Invalid base32 secret')
        value = (value << 5) | idx
        bits += 5
        if (bits >= 8) {
            bytes.push((value >>> (bits -8)) & 255)
            bits -= 8
        }
    }
    return Buffer.from(bytes)
}

export function generateSecret() {
    return base32Encode(crypto.randomBytes(20))
}

export function totpAt(secretBase32, step, digits = 6) {
    const counter = Buffer.alloc(8)
    counter.writeBigUInt64BE(BigInt(step))
    const hmac = crypto.createHmac('sha1', base32Decode(secretBase32)).update(counter).digest()
    const offset = hmac[hmac.length - 1] & 0x0f
    const binary = 
        ((hmac[offset] & 0x7f) << 24) |
        (hmac[offset + 1] << 16) |
        (hmac[offset + 2] << 8) |
        hmac[offset + 3]
    return String(binary % 10 ** digits).padStart(digits, '0')
}

// Returns the matching step number, or null. Allows one step of clock drift either way.
// afterStep blocks replay: a step that was already used (or an older one) is rejected.
export function verifyTotp(secretBase32, code, { now = Date.now(), window = 1, afterStep = null } = {}) {
    const cleaned = String(code ?? '').replace(/\s+/g, '')
    if (!/^\d{6}$/.test(cleaned)) return null
    const current = Math.floor(now / 1000 / STEP_SECONDS)
    const given = Buffer.from(cleaned)
    let matched = null
    for (let offset = -window; offset <= window; offset++) {
        const step = current + offset
        const expected = Buffer.from(totpAt(secretBase32, step))
        const same = crypto.timingSafeEqual(given, expected)
        if (same && (afterStep === null || afterStep === undefined || step > Number(afterStep))) {
            matched = step
        }
    }
    return matched
}

export function otpauthUrl({ secret, account, issuer }) {
    const label = encodeURIComponent(issuer) + ':' + encodeURIComponent(account)
    return `otpauth://totp/${label}?secret=${secret}&issuer=${encodeURIComponent(issuer)}` +
        `&algorithm=SHA1&digits=6&period=${STEP_SECONDS}`
}

//encrypting the secret before stored in database
function getKey() {
    const hex = process.env.MFA_ENCRYPTION_KEY
    if (!hex || !/^[0-9a-fA-F]{64}$/.test(hex)) {
        throw new Error(
            'MFA_ENCRYPTION_KEY is missing or invalid. Add 64 hex characters to .env. ' +
            'Generate one with: node -e "console.log(require(\'crypto\').randomBytes(32).toString(\'hex\'))"'
        )
    }
    return Buffer.from(hex, 'hex')
}

export function assertEncryptionKey() { getKey() }

export function encryptSecret(plain) {
    const iv = crypto.randomBytes(12)
    const cipher = crypto.createCipheriv('aes-256-gcm', getKey(), iv)
    const data = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()])
    return ['v1', iv.toString('base64'), cipher.getAuthTag().toString('base64'), data.toString('base64')].join(':')
}

export function decryptSecret(stored) {
    const [version, iv, tag, data] = String(stored).split(':')
    if (version !== 'v1') throw new Error('Unknown secret format')
    const decipher = crypto.createDecipheriv('aes-256-gcm', getKey(), Buffer.from(iv, 'base64'))
    decipher.setAuthTag(Buffer.from(tag, 'base64'))
    return Buffer.concat([decipher.update(Buffer.from(data, 'base64')), decipher.final()]).toString('utf8')
}

//recovery codes
export function generateRecoveryCodes(count = 10) {
    return Array.from({ length: count }, () => {
        const hex = crypto.randomBytes(5).toString('hex')
        return hex.slice(0, 5) + '-' + hex.slice(5)
    })
}

//returns the 10-char form that gets hashed, or null if it doesn't look like a recovery code
export function normalizeRecoveryCode(input) {
    const cleaned = String(input ?? '').toLowerCase().replace(/[\s-]/g, '')
    return /^[0-9a-f]{10}$/.test(cleaned) ? cleaned : null
}