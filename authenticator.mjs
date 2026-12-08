import { totpAt } from './mfa.js'

const key = (process.argv[2] || '').replace(/\s+/g, '')
if (!key) {
    console.log('Usage: node authenticator.mjs YOURKEY')
    process.exit(1)
}

function show() {
    const now = Math.floor(Date.now() / 1000)
    const code = totpAt(key, Math.floor(now / 30))
    const left = 30 - (now % 30)
    process.stdout.write(`\r  Code: ${code.slice(0, 3)} ${code.slice(3)}   (changes in ${String(left).padStart(2, ' ')}s)   `)
}

show()
setInterval(show, 1000)
