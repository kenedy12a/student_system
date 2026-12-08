const $ = (id) => document.getElementById(id)

function show(...ids) {
    for (const id of ['offSection', 'setupSection', 'recoverySection', 'onSection']) {
        $(id).hidden = !ids.includes(id)
    }
}

function say(text) { $('message').textContent = text || '' }

async function post(url, body) {
    const response = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body || {})
    })
    const data = await response.json().catch(() => ({}))
    return { ok: response.ok, status: response.status, data }
}

async function refresh() {
    const response = await fetch('/mfa/status')
    if (response.status === 401) {
        window.location.href = 'index.html'
        return
    }
    const data = await response.json()
    $('required').hidden = !data.enrollementRequired
    if (data.enabled) {
        $('status').textContent = 'Two-step verification is ON.'
        $('remaining').textContent = 'Recovery codes left: ${data.recoveryCodesRemaining}'
        //faculty cannot turn it off
        $('disableForm').hidden = !data.canDisable
        $('disableTitle').hiddten = !data.canDisable
        $('facultyNote').hiddten = data.canDisable
        show('onSection')
    } else {
        $('status').textContent = 'Two-step verification is OFF.'
        show('offSection')
    }
}

$('startSetup').addEventListener('click', async () => {
    say('')
    const { ok, data } = await post('/mfa/setup')
    if (!ok) return say(data.message || 'Could not start setup')

    $('secret').textContent = data.secret.match(/.{1,4}/g).join(' ')
    if (data.qr) {
        $('qr').src = data.qr
        $('qr').hidden = false
    }
    show('startupSection')
})

$('enableForm').addEventListener('submit', async (e) => {
    e.preventDefault()
    say('')
    const { ok, data } = await post('/mfa/enable', { code: $('enableCode').value })
    if (!ok) return say(data.message || 'Could not turn on')

    $('enableCode').value = ''
    const list = $('recoveryList')
    list.textContent = ''
    for (const code of data.recoveryCodes) {
        const line = document.createElement('div')
        line.textContent = code
        list.appendChild(line)
    }
    $('status').textContent = 'Two-step verification is ON.'
    //a forced enrollment also completed the login, so offer the way into the app
    $('continueBox').hidden = !data.loggedIn
    $('required').hidden = true
    show('recoverySection')
})

$('disableForm').addEventListener('submit', async (e) => {
    e.preventDefault()
    say('')
    const { ok, data } = await post('/mfa/disable', {
        password: $('disablePassword').value,
        code: $('disableCode').value
    })
    $('disablePassword').value = ''
    $('disableCode').value = ''
    if (!ok) return say(data.message || 'Could not turn off')
    say('Two-step verification turned off.')
    refresh()
})

refresh()