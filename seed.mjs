import mysql from 'mysql2'
import bcrypt from 'bcrypt'

const conn = mysql.createConnection({
    host: 'localhost',
    user: 'root',
    password: process.env.DB_PASSWORD,
    database: 'student_system',
    allowPublicKeyRetrieval: true
})
const q = (sql, p) => new Promise((res, rej) => conn.query(sql, p, (e, r) => e ? rej(e) : res(r)))

const facultyHash = await bcrypt.hash('Faculty123!', 10)
const studentHash = await bcrypt.hash('Student123!', 10)

await q("INSERT INTO allusers (first_name, last_name, email, password_hash, role) VALUES ('Fran', 'Faculty', 'faculty@test.edu', ?, 'faculty')", [facultyHash])

const s = await q("INSERT INTO allusers (first_name, last_name, email, password_hash, role, gender, date_of_birth) VALUES ('Sam', 'Student', 'student@test.edu', ?, 'student', 'Other', '2003-05-01')", [studentHash])
await q('INSERT INTO if_student (student_id, gpa, total_credits, tuition_amount, account_balance) VALUES (?, 0.00, 0, 0.00, 0.00)', [s.insertId])

console.log('Created faculty@test.edu / Faculty123!  and  student@test.edu / Student123!')
conn.end()
