
import mysql from 'mysql2'
import bcrypt from 'bcrypt'
import dotenv from 'dotenv'

dotenv.config()

const conn = mysql.createConnection({
    host: 'localhost',
    user: 'root',
    password: '',
    database: 'student_system'
})

const users = [
    {
        first_name: 'Faculty',
        last_name: 'Test',
        email: 'faculty@test.com',
        password: 'Faculty123!',
        role: 'faculty'
    },
    {
        first_name: 'Student',
        last_name: 'One',
        email: 'student1@test.com',
        password: 'Student123!',
        role: 'student'
    },
    {
        first_name: 'Student',
        last_name: 'Two',
        email: 'student2@test.com',
        password: 'Student123!',
        role: 'student'
    }
]

async function seedUsers() {
    conn.connect(async function(err) {
        if (err) {
            console.error('Database connection failed:', err)
            return
        }

        console.log('Database connected')

        try {
            for (const user of users) {
                const passwordHash = await bcrypt.hash(user.password, 10)

                const sql = `
                    INSERT INTO allUsers
                    (first_name, last_name, email, password_hash, role,
                     failed_login_attempts, temp_lockout)
                    VALUES (?, ?, ?, ?, ?, 0, NULL)
                `

                await new Promise((resolve, reject) => {
                    conn.query(
                        sql,
                        [
                            user.first_name,
                            user.last_name,
                            user.email,
                            passwordHash,
                            user.role
                        ],
                        (err, results) => {
                            if (err) reject(err)
                            else resolve(results)
                        }
                    )
                })

                console.log(`Created ${user.role}: ${user.email}`)
            }

            console.log('Seeding completed!')
        } catch (error) {
            console.error('Seeding failed:', error.message)
        } finally {
            conn.end()
        }
    })
}

seedUsers()