import express from 'express'
import dotenv from 'dotenv'
import mysql from 'mysql2'
import bodyparser from 'body-parser'
import cors from 'cors'
import bcrypt from 'bcrypt'
import session from 'express-session'
import rateLimit from 'express-rate-limit'
import path from 'path'
import { fileURLToPath } from 'url'
import {
    generateSecret, verifyTotp, otpauthUrl, encryptSecret, decryptSecret, assertEncryptionKey, generateRecoveryCodes, normalizeRecoveryCode
} from './mfa.js'

const __dirname = path.dirname(fileURLToPath(import.meta.url))

dotenv.config()
assertEncryptionKey() // stop at startup if MFA_ENCRYPTION_KEY is missing

const app = express()
app.use(cors())
app.use(bodyparser.json())
app.use(session({
    secret: 'super secret',
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,
        secure: false,
        maxAge: 1000 * 60 * 30
    }

}))

const conn = mysql.createConnection({
    host:'localhost',
    user: 'root',
    password: process.env.DB_PASSWORD,
    database: 'student_system',
    allowPublicKeyRetrieval: true
})

conn.connect(function(err){
    if(err) throw new Error(err)
    console.log('Database connected successfully')
})

// Part E: audit security-relevant requests without recording credentials.
function writeAuditLog(req, eventType, outcome, reasonCode = null) {
    const sessionUser = req.session?.user
    const match = req.path.match(/^\/students\/(\d+)/)
    const targetStudentId = req.auditTargetStudentId ?? (match ? Number(match[1]) : null)

    conn.query(
        'INSERT INTO security_audit_log ' +
        '(actor_user_id, actor_role, event_type, target_student_id, outcome, reason_code, http_method, request_path) ' +
        'VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
        [
            req.auditActorUserId ?? sessionUser?.id ?? null,
            req.auditActorRole ?? sessionUser?.role ?? null,
            eventType,
            targetStudentId,
            outcome,
            reasonCode,
            req.method,
            req.path
        ],
        (err) => {
            if (err) console.error('Security audit log write failed:', err.message)
        }
    )
}

app.use((req, res, next) => {
    if (req.session?.user) {
        req.auditActorUserId = req.session.user.id
        req.auditActorRole = req.session.user.role
    }

    res.on('finish', () => {
        const status = res.statusCode
        const outcome = status >= 400 ? 'failure' : 'success'
        const reasonCode = req.auditReasonCode ?? (req.method === 'POST' && req.path === '/login' && status === 401
            ? 'login_failed'
            : status === 429
                ? 'rate_limited'
                : status === 401
                    ? 'authentication_required'
                    : status === 403
                        ? 'authorization_denied'
                        : status >= 500
                            ? 'server_error'
                            : status >= 400
                                ? 'request_rejected'
                                : null)

        if (req.method === 'POST' && req.path === '/login') {
            return writeAuditLog(req, 'login_attempt', outcome, reasonCode)
        }
        //MFA additions
        if (req.method === 'POST' && req.path === '/login/mfa') {
            return writeAuditLog(req, 'mfa_verify', outcome, reasonCode)
        }
        if (req.method === 'POST' && req.path === '/mfa/setup') {
            return writeAuditLog(req, 'mfa_setup_started', outcome, reasonCode)
        }
        if (req.method === 'POST' && req.path === '/mfa/enable') {
            return writeAuditLog(req, 'mfa_enabled', outcome, reasonCode)
        }
        if (req.method === 'POST' && req.path === '/mfa/disable') {
            return writeAuditLog(req, 'mfa_disabled', outcome, reasonCode)
        }
        //end MFA additions
        if (status === 401 || status === 403) {
            return writeAuditLog(req, 'unauthorized_access', 'failure', reasonCode)
        }
        if (req.method === 'POST' && req.path === '/logout') {
            return writeAuditLog(req, 'logout', outcome, reasonCode)
        }
        if (req.method === 'POST' && req.path === '/students') {
            return writeAuditLog(req, 'faculty_student_create', outcome, reasonCode)
        }
        if (req.method === 'DELETE' && /^\/students\/\d+$/.test(req.path)) {
            return writeAuditLog(req, 'faculty_student_delete', outcome, reasonCode)
        }
        if (req.method === 'PUT' && /^\/students\/\d+\/contact$/.test(req.path)) {
            return writeAuditLog(req, 'student_contact_update', outcome, reasonCode)
        }
        if (req.method === 'PUT' && /^\/students\/\d+\/academic-finances$/.test(req.path)) {
            return writeAuditLog(req, 'student_academic_finance_update', outcome, reasonCode)
        }
        if (req.method === 'PUT' && /^\/students\/\d+$/.test(req.path)) {
            return writeAuditLog(req, 'student_personal_info_update', outcome, reasonCode)
        }
    })
    next()
})

//faculty accounts count as logged in only after second factor was verified
//students may use MFA but it's optional
function hasFullAccess(user) {
    return !!user && (user.role !== 'faculty' || user.mfaVerified === true)
}

function rejectUnverified(req, res) {
    req.auditReasonCode = 'mfa_required'
    return res.status(403).json({
        message: 'Two-step verification is required',
        mfaRequired: true
    })
}

function requireLogin(req, res, next) {
    if (!req.session.user) {
        return res.status(401).json({
            message: 'Please log in first'
        })
    }
    if (!hasFullAccess(req.session.user)) return rejectUnverified(req, res) //mfa
    next()
}

function requireFaculty(req, res, next) {
    if (!req.session.user) {
        return res.status(401).json({
            message: 'Please log in first'
        })
    }
    if (!hasFullAccess(req.session.user)) return rejectUnverified(req, res) //mfa
    if (req.session.user.role !== 'faculty') {
        return res.status(403).json({
            message: 'Access denied. Faculty only.'
        })
    }
    next()
}

function requireStudentOrFaculty(req, res, next) {
    if (!req.session.user) {
        return res.status(401).json({
            message: 'Please log in first'
        })
    }
    if (!hasFullAccess(req.session.user)) return rejectUnverified(req, res) //mfa

    const requestedId = Number(req.params.id)
    const loggedInUser = req.session.user
    if (loggedInUser.role === 'faculty') {
        return next()
    }

    if (loggedInUser.role === 'student' && loggedInUser.id === requestedId) {
        return next()
    }

    return res.status(403).json({
        message: 'Access denied. You can only access your own information'
    })
}

//used only by the MFA enrollment routes. a faculty member who has passed the PW step still has to enroll. an enrollment session can reach nothing else
function requireMfaSession(req, res, next) {
    const user = req.session.user
    if (user && hasFullAccess(user)) {
        req.mfaUser = { id: user.id, role: user.role, enrolling: false }
        return next()
    }
    const enrollment = req.session.enrollment
    if (!user && enrollment && enrollment.expires > Date.now()) {
        req.mfaUser = { id: enrollment.id, role: enrollment.role, enrolling: true }
        req.auditActorUserId = enrollment.id
        req.auditActorRole = enrollment.role
        return next()
    }
    if (enrollment) delete req.session.enrollment
    return res.status(401).json({ message: 'Please log in first' })
}
//end mfa enrollment

function validateAcademic(req, res, next) {
    const { gpa, total_credits, tuition_amount, account_balance } = req.body
    const isNum = v => v !== '' && v !== null && v !== undefined && Number.isFinite(Number(v))

    if (!isNum(gpa) || Number(gpa) < 0 || Number(gpa) > 4)
        return res.status(400).json({ message: 'GPA must be between 0 and 4' })
    if (!Number.isInteger(Number(total_credits)) || Number(total_credits) < 0 || Number(total_credits) > 300)
        return res.status(400).json({ message: 'Credits must be a whole number from 0 to 300' })
    if (!isNum(tuition_amount) || Number(tuition_amount) < 0)
        return res.status(400).json({ message: 'Tuition cannot be negative'})
    if (!isNum(account_balance))
        return res.status(400).json({ message: 'Account balance must be a number'})
    next()
}

//mfa helpers
const query = (sql, params = []) => new Promise((resolve, reject) => {
    conn.query(sql, params, (err, results) => err ? reject(err) : resolve(results))
})

const LOCKOUT_SQL =
    'UPDATE allusers SET failed_login_attempts = failed_login_attempts + 1, ' + 
    'temp_lockout = CASE WHEN failed_login_attempts + 1 >= 3 THEN DATE_ADD(NOW(), INTERVAL 1 MINUTE) ELSE temp_lockout END WHERE id = ?'

//create the real session (new session id prevents a session fixation)
function establishSession(req, user, mfaVerified) {
    return new Promise((resolve, reject) => {
        req.session.regenerate((err) => {
            if (err) return reject(err)

                req.session.user = { id: user.id, role: user.role, mfaVerified }

                req.session.save((err) => err ? reject(err) : resolve())
        })
    })
}

async function startSession(req, res, user, mfaVerified = false) {
    try {
        await establishSession(req, user, mfaVerified)
        res.json({
            message: 'Login successful',
            user: { id: user.id, first_name: user.first_name, role: user.role }
        })
    } catch (err) {
        res.status(500).json({ error: 'Session error' })
    }
}
//faculty w/o mfa, right PW but this session can only enroll
function beginEnrollment(req, res, user) {
    req.auditReasonCode = 'mfa_enrollment_required'
    req.session.regenerate((err) => {
        if (err) return res.status(500).json({ error: 'Session error' })

        req.session.enrollment = {
            id: user.id,
            role: user.role,
            expires: Date.now() + 10 * 60 * 1000,
            attempts: 0
        }

        req.session.save((err) => {
            if (err) return res.status(500).json({ error: 'Session error' })

            res.json({
                message: 'Two-step verification must be set up before you can continue',
                enrollmentRequired: true
            })
        })
    })
}

//PW correct but still needs a second factor. this session only remembers 'who' for 5 minutes and grants no access to anything
function beginMfaChallenge(req, res, user) {
    req.auditReasonCode = 'mfa_required'
    req.session.regenerate((err) => {
        if (err) return res.status(500).json({ error: 'Session error '})

        req.session.pendingMfa = {
            id: user.id,
            role: user.role,
            expires: Date.now() + 5 * 60 * 1000,
            attempts: 0
        }

        req.session.save((err) => {
            if (err) return res.status(500).json({ error: 'Session error'})

            res.json({ message: 'Enter your authentication code', mfaRequired: true})
        })
    })
}

//accepts either a 6 digit code or recovery code
async function checkSecondFactor(user, rawCode) {
    const raw = String(rawCode ?? '').trim()

    if (/^\d{3}\s?\d{3}$/.test(raw)) {
        const secret = decryptSecret(user.mfa_secret)
        const step = verifyTotp(secret, raw, { afterStep: user.mfa_last_step })
        if (step === null) return false
        //only one request can claim a given step, so code can't be used twice
        const result = await query(
            'UPDATE allusers SET mfa_last_step = ? WHERE id = ? AND (mfa_last_step IS NULL OR mfa_last_step < ?)',
            [step, user.id, step]
        )
        return result.affectedRows === 1
    }

    const code = normalizeRecoveryCode(raw)
    if (!code) return false
    const rows = await query(
        'SELECT id, code_hash FROM mfa_recovery_codes WHERE user_id = ? AND used_at IS NULL',
        [user.id]
    )
    for (const row of rows) {
        if (await bcrypt.compare(code, row.code_hash)) {
            const result = await query(
                'UPDATE mfa_recovery_codes SET used_at = NOW() WHERE id = ? AND used_at IS NULL',
                [row.id]
            )
            return result.affectedRows === 1
        }
    }
    return false
}

//optional QR code (runs if you run 'npm install qrcode)
async function makeQr(url) {
    try {
        const mod = await import('qrcode')
        return await mod.default.toDataURL(url)
    } catch {
        return null
    }
}

const mfaLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 10,
    message: { message: 'Too many attempts. Please try again later.'}
})



// rate limiter for login
const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 5,
    message: {
        message: 'Too many login attempts. Please try again later.'
    }
})

app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'))
})

app.get('/login.js', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'login.js'))
})


app.get('/student.html', requireLogin, (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'student.html'))
})

//faculty page cannot be opened without MFA
app.get('/students.html', requireLogin, (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'students.html'))
})

app.get('/security.html', requireMfaSession, (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'security.html'))
})

app.use(express.static(path.join(__dirname, 'public')))

app.post('/login', loginLimiter, function (req, res) {
    const { email, password } = req.body

    conn.query('SELECT * FROM allusers WHERE email = ?', [email], async (err, results) => {
        if (err) return res.status(500).json({ error: err.message })

        if (results.length === 0) {
            return res.status(401).json({ message: 'Invalid email or password' })
        }

        const user = results[0]
        req.auditActorUserId = user.id
        req.auditActorRole = user.role
        if (user.temp_lockout && new Date(user.temp_lockout) > new Date()) {
            return res.status(401).json({
                message: 'Account temporarily locked. Please try again in 1 minute.' // lockout if U or P is invalid multiple times
            })
        }

        const isMatch = await bcrypt.compare(password, user.password_hash) //comparing the user-given password to the hash

        if (!isMatch) {
            conn.query(
                'UPDATE allusers SET failed_login_attempts = failed_login_attempts + 1, temp_lockout = CASE WHEN failed_login_attempts +1 >= 3 THEN DATE_ADD(NOW(), INTERVAL 1 MINUTE) ELSE temp_lockout END WHERE id = ?',
                [user.id],
                (err) => {
                    if (err) return res.status(500).json({ error: 'Database error' })

                    return res.status(401).json({ message: 'Invalid email or password' })
                }
            )
            return
        }

        //with MFA on, the failed-attempt counter is cleared only after the code is verified too
        if (user.mfa_enabled) return beginMfaChallenge(req, res, user)

        conn.query(
            'UPDATE allusers SET failed_login_attempts = 0, temp_lockout = NULL WHERE id =?',
            [user.id],
            (err) => {
                if (err) return res.status(500).json({ error: 'Database error' })

                //faculty must have MFA, no PW-only faculty session exists
                if (user.role === 'faculty') return beginEnrollment(req, res, user)
                
                startSession(req, res, user, false)
            }
        )
    })
})

app.post('/logout', function(req, res) {
    req.session.destroy(function(err) {
        if (err) {
            return res.status(500).json({
                message: 'Logout failed'
            })
        }
        res.clearCookie('connect.sid')

        res.json({
            message: 'Logout successful'
        })
    })
})

app.get('/me', requireLogin, (req, res) => {
    res.json({
        id: req.session.user.id,
        role: req.session.user.role
    })
})

//mfa routes: step 2 of login
app.post('/login/mfa', mfaLimiter, async function (req, res) {
    const pending = req.session.pendingMfa
    if (!pending || pending.expires < Date.now()) {
        if (pending) delete req.session.pendingMfa
        req.auditReasonCode = 'mfa_session_expired'
        return res.status(401).json({ message: 'Your login expired. Please log in again.' })
    }
    req.auditActorUserId = pending.id
    req.auditActorRole = pending.role

    const { code } = req.body
    if (typeof code !== 'string' || code.length === 0 || code.length > 32) {
        return res.status(400).json({ message: 'Enter your authentication code' })
    }

    try {
        const rows = await query('SELECT * FROM allusers WHERE id = ?', [pending.id])
        const user = rows[0]
        if (!user || !user.mfa_enabled) {
            delete req.session.pendingMfa
            return res.status(401).json({ message: 'Please log in again' })
        }
        if (user.temp_lockout && new Date(user.temp_lockout) > new Date()) {
            req.auditReasonCode = 'account_locked'
            return res.status(401).json({ message: 'Account temporarily locked. Please try again in 1 minute.' })
        }

        if (!(await checkSecondFactor(user, code))) {
            await query(LOCKOUT_SQL, [user.id])
            pending.attempts += 1
            req.auditReasonCode = 'mfa_code_invalid'
            if (pending.attempts >= 5) {
                delete req.session.pendingMfa //must enter the PW again
            }
            return res.status(401).json({ message: 'Invalid authentication code' })
        }

        await query('UPDATE allusers SET failed_login_attempts = 0, temp_lockout = NULL WHERE id = ?', [user.id])
        startSession(req, res, user, true)
    } catch (err) {
        console.error('MFA verification error:', err.message)
        res.status(500).json({ message: 'Server error' })
    }
})

app.get('/mfa/status', requireMfaSession, async function (req, res) {
    try {
        const id = req.mfaUser.id
        const [user] = await query('SELECT mfa_enabled FROM allusers WHERE id = ?', [id])
        const [{ remaining }] = await query(
            'SELECT COUNT(*) AS remaining FROM mfa_recovery_codes WHERE user_id = ? AND used_at IS NULL',
            [id]
        )
        res.json({
            enabled: !!user.mfa_enabled,
            enrollmentRequired: req.mfaUser.enrolling,
            canDisable: req.mfaUser.role !== 'faculty',
            recoveryCodesRemaining: remaining
        })
    } catch (err) {
        res.status(500).json({ message: 'Database error' })
    }
})

// Start setup: create a secret and show it. MFA is not on until the first code is confirmed.
app.post('/mfa/setup', requireMfaSession, mfaLimiter, async function (req, res) {
    try {
        const id = req.mfaUser.id
        const [user] = await query('SELECT email, mfa_enabled FROM allusers WHERE id = ?', [id])
        if (user.mfa_enabled) {
            return res.status(409).json({ message: 'MFA is already enabled' })
        }
        const secret = generateSecret()
        await query('UPDATE allusers SET mfa_pending_secret = ? WHERE id = ?', [encryptSecret(secret), id])

        const url = otpauthUrl({ secret, account: user.email, issuer: 'Student System' })
        res.json({ secret, otpauthUrl: url, qr: await makeQr(url) })
    } catch (err) {
        console.error('MFA setup error:', err.message)
        res.status(500).json({ message: 'Server error' })
    }
})

// Confirm the first code, turn MFA on, and hand out recovery codes (shown only this once).
// For a faculty member who was forced to enroll, this is also what completes the login.
app.post('/mfa/enable', requireMfaSession, mfaLimiter, async function (req, res) {
    const { code } = req.body
    try {
        const id = req.mfaUser.id
        const [user] = await query('SELECT mfa_enabled, mfa_pending_secret FROM allusers WHERE id = ?', [id])
        if (user.mfa_enabled) return res.status(409).json({ message: 'MFA is already enabled' })
        if (!user.mfa_pending_secret) {
            return res.status(400).json({ message: 'Start setup first' })
        }

        const secret = decryptSecret(user.mfa_pending_secret)
        const step = verifyTotp(secret, code)
        if (step === null) {
            req.auditReasonCode = 'mfa_code_invalid'
            if (req.mfaUser.enrolling) {
                const enrollment = req.session.enrollment
                enrollment.attempts += 1
                if (enrollment.attempts >= 5) delete req.session.enrollment // must log in again
            }
            return res.status(401).json({ message: 'That code is not correct. Check the app and try again.' })
        }

        const recoveryCodes = generateRecoveryCodes()
        const hashes = await Promise.all(recoveryCodes.map(c => bcrypt.hash(normalizeRecoveryCode(c), 10)))
        await query('DELETE FROM mfa_recovery_codes WHERE user_id = ?', [id])
        for (const hash of hashes) {
            await query('INSERT INTO mfa_recovery_codes (user_id, code_hash) VALUES (?, ?)', [id, hash])
        }
        await query(
            'UPDATE allusers SET mfa_enabled = TRUE, mfa_secret = mfa_pending_secret, mfa_pending_secret = NULL, mfa_last_step = ? WHERE id = ?',
            [step, id]
        )

        if (req.mfaUser.enrolling) {
            // The user just proved they hold the new second factor, so the login is complete
            const [fresh] = await query('SELECT id, first_name, role FROM allusers WHERE id = ?', [id])
            await establishSession(req, fresh, true)
            return res.json({ message: 'MFA enabled', recoveryCodes, loggedIn: true })
        }
        res.json({ message: 'MFA enabled', recoveryCodes })
    } catch (err) {
        console.error('MFA enable error:', err.message)
        res.status(500).json({ message: 'Server error' })
    }
})

// Turning MFA off needs the password AND a current code
app.post('/mfa/disable', requireLogin, mfaLimiter, async function (req, res) {
    if (req.session.user.role === 'faculty') {
        req.auditReasonCode = 'mfa_required_for_role'
        return res.status(403).json({ message: 'Two-step verification cannot be turned off for faculty accounts' })
    }
    const { password, code } = req.body
    if (typeof password !== 'string' || typeof code !== 'string') {
        return res.status(400).json({ message: 'Password and code are required' })
    }
    try {
        const id = req.session.user.id
        const [user] = await query('SELECT * FROM allusers WHERE id = ?', [id])
        if (!user.mfa_enabled) return res.status(409).json({ message: 'MFA is not enabled' })

        const passwordOk = await bcrypt.compare(password, user.password_hash)
        if (!passwordOk || !(await checkSecondFactor(user, code))) {
            req.auditReasonCode = 'mfa_code_invalid'
            return res.status(401).json({ message: 'Password or code is incorrect' })
        }

        await query(
            'UPDATE allusers SET mfa_enabled = FALSE, mfa_secret = NULL, mfa_pending_secret = NULL, mfa_last_step = NULL WHERE id = ?',
            [id]
        )
        await query('DELETE FROM mfa_recovery_codes WHERE user_id = ?', [id])
        res.json({ message: 'MFA disabled' })
    } catch (err) {
        console.error('MFA disable error:', err.message)
        res.status(500).json({ message: 'Server error' })
    }
})


app.get('/students', requireLogin, function(req,res){
    const user = req.session.user
    let query = `
        SELECT
            allusers.id,
            allusers.first_name,
            allusers.last_name,
            allusers.email,
            allusers.gender,
            allusers.date_of_birth,
            allusers.address,
            allusers.phone,
            if_student.gpa,
            if_student.total_credits,
            if_student.tuition_amount,
            if_student.account_balance
        FROM allusers
        JOIN if_student
            ON allusers.id = if_student.student_id
    `;
    let params = []
    if (user.role === 'student') {
        query += ' WHERE allusers.id = ?'            
        params.push(user.id)
    }
    conn.query(query, params, (err, results) => {
        if (err) {
            return res.status(500).json({ message: 'Database error' })
        }

        res.json({
            message: 'Got students',
            results
        })
    })
})

app.get('/students/:id', requireStudentOrFaculty, function(req,res){
    const id = req.params.id
    conn.query('SELECT id, first_name, last_name, email, gender, date_of_birth, address, phone FROM allusers WHERE role = "student" AND id = ?',[id],(err,results)=>{
        if (err) {
            return res.status(500).json({
                message: 'Database error'
            })
        }

        if (results.length === 0) {
            return res.status(404).json({
                message: 'Student not found'
            })
        }

        res.json({
            message: 'Student information received',
            student: results[0]
        })
    })
})


app.post('/students', requireFaculty, async function(req, res) {
    const {
        first_name,
        last_name,
        email,
        password,
        gender,
        date_of_birth
    } = req.body;

    try {
        // Hash the new student's password
        const passwordHash = await bcrypt.hash(password, 10);

        // Start a transaction so both inserts succeed or neither does
        conn.beginTransaction((err) => {
            if (err) {
                return res.status(500).json({ message: 'Could not start transaction' });
            }

            console.log('ADD STUDENT REQUEST');
            console.log('Email submitted:', email);
            // Check whether the email already exists
            conn.query(
                'SELECT id FROM allusers WHERE email = ?',
                [email],
                (err, results) => {
                    if (err) {
                        return conn.rollback(() =>
                            res.status(500).json({ message: 'Database error checking email' })
                        );
                    }

                    if (results.length > 0) {
                        return conn.rollback(() =>
                            res.status(409).json({ message: 'Email already exists' })
                        );
                    }

                    console.log('ABOUT TO INSERT:', email);
                    console.log('Existing email check results:', results);
                    // Insert the login account
                    const sql = `
                        INSERT INTO allusers
                        (first_name, last_name, email, password_hash, role, gender, date_of_birth)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                    `;

                    conn.query(
                        sql,
                        [first_name, last_name, email, passwordHash, 'student', gender, date_of_birth],
                        (err, results) => {
                            if (err) {
                                return conn.rollback(() =>
                                    res.status(500).json({
                                        message: 'Could not create student account',
                                        error: err.message
                                    })
                                );
                            }

                            // Get the ID generated by MySQL
                            const studentId = results.insertId;
                            req.auditTargetStudentId = studentId;

                            // Insert the student's academic and financial record
                            conn.query(
                                `INSERT INTO if_student
                                (student_id, gpa, total_credits, tuition_amount, account_balance)
                                VALUES (?, 0.00, 0, 0.00, 0.00)`,
                                [studentId],
                                (err) => {
                                    if (err) {
                                        return conn.rollback(() =>
                                            res.status(500).json({
                                                message: 'Could not create student academic record',
                                                error: err.message
                                            })
                                        );
                                    }

                                    // Commit both inserts
                                    conn.commit((err) => {
                                        if (err) {
                                            return conn.rollback(() =>
                                                res.status(500).json({
                                                    message: 'Could not save student'
                                                })
                                            );
                                        }

                                        return res.status(201).json({
                                            message: 'Student added successfully',
                                            userID: studentId
                                        });
                                    });
                                }
                            );
                        }
                    );
                }
            );
        });
    } catch (error) {
        return res.status(500).json({
            message: 'Error hashing password'
        });
    }
});


app.put('/students/:id', requireFaculty, function(req,res){
    const id = req.params.id
    const {first_name,last_name,email,gender,date_of_birth} = req.body
    conn.query('UPDATE allusers SET first_name = ?, last_name = ?, email = ?, gender = ?, date_of_birth = ? WHERE id = ?',[first_name,last_name,email,gender,date_of_birth,id],(err,results)=>{
        if(err) throw new Error(err)
        res.json({message: 'Updated a student',results})
    })
})

app.delete('/students/:id', requireFaculty, function(req,res){
    const id = req.params.id
    conn.query('DELETE FROM allusers WHERE id = ?',[id],(err,results)=>{
    if(err) throw new Error(err)
    res.json({message: 'Deleted a student',results})
    })
})

app.put('/students/:id/contact', requireStudentOrFaculty, function(req, res) {
    const id = req.params.id
    const { address, phone } = req.body
    conn.query(
        'UPDATE allusers SET address = ?, phone = ? WHERE id = ? AND role = "student"',
        [address, phone, id],
        (err, results) => {
            if (err) {
                return res.status(500).json({
                    message: 'Database error'
                })
            }

            if (results.affectedRows === 0) {
                return res.status(404).json({
                    message: 'Student not found'
                })
            }

            res.json({
                message: 'Contact information updated sucessfully',
            })
        }
    )
})

app.put('/students/:id/academic-finances', requireFaculty, validateAcademic, function(req, res) {

    const id = req.params.id;

    const {
        gpa,
        total_credits,
        tuition_amount,
        account_balance
    } = req.body;

    conn.query(
        `UPDATE if_student
         SET gpa = ?,
             total_credits = ?,
             tuition_amount = ?,
             account_balance = ?
         WHERE student_id = ?`,
        [gpa, total_credits, tuition_amount, account_balance, id],
        (err, results) => {

            if (err) {
                console.error(err);

                return res.status(500).json({
                    message: 'Database error updating academic information'
                });
            }

            if (results.affectedRows === 0) {
                return res.status(404).json({
                    message: 'Student academic record not found'
                });
            }

            res.json({
                message: 'Student academic and financial information updated successfully'
            });
        }
    );
});

app.put('/students/:id', requireFaculty, function(req, res) {

    const id = req.params.id;

    const {
        first_name,
        last_name,
        email,
        gender,
        date_of_birth
    } = req.body;

    conn.query(
        `UPDATE allusers
         SET first_name = ?,
             last_name = ?,
             email = ?,
             gender = ?,
             date_of_birth = ?
         WHERE id = ? AND role = 'student'`,
        [first_name, last_name, email, gender, date_of_birth, id],
        (err, results) => {

            if (err) {
                console.error(err);

                return res.status(500).json({
                    message: 'Database error updating student information'
                });
            }

            if (results.affectedRows === 0) {
                return res.status(404).json({
                    message: 'Student not found'
                });
            }

            res.json({
                message: 'Student personal information updated successfully'
            });
        }
    );
});

app.listen(3000, () => {
    console.log('Server is running on port 3000')
})