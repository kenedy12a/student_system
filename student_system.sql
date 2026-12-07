CREATE DATABASE student_system;
USE student_system;

CREATE TABLE allUsers (
    id INT AUTO_INCREMENT PRIMARY KEY,
    first_name VARCHAR(100) NOT NULL,
    last_name VARCHAR(100) NOT NULL,
    password_hash VARCHAR(255), -- Will be encrypted later with bcrypt
    role ENUM('student','faculty'), -- Either student or faculty
    failed_login_attempts INT DEFAULT 0,
    temp_lockout TIMESTAMP NULL DEFAULT NULL, -- If failed too many times, add time to this to lockout account
    email VARCHAR(150) UNIQUE,
    gender VARCHAR(10),
    date_of_birth DATE,

    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
);

CREATE TABLE if_student (
    student_id INT PRIMARY KEY,
    gpa DECIMAL(3, 2) DEFAULT 0.00,
    total_credits INT DEFAULT 0,
    tuition_amount DECIMAL(10,2) DEFAULT 0.00,
    FOREIGN KEY (student_id) REFERENCES allUsers(id) ON DELETE CASCADE
);