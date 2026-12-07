USE student_system;

-- MFA columns
ALTER TABLE allUsers
    ADD COLUMN mfa_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN mfa_secret VARCHAR(255) NULL,
    ADD COLUMN mfa_pending_seccret VARCHAR(255) NULL,
    ADD COLUMN mfa_last_step BIGINT NULL;

-- one time recovery codes, stored as bcrypt hashes
CREATE TABLE IF NOT EXISTS mfa_recovery_codes (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    code_hash VARCHAR(255) NOT NULL,
    used_at TIMESTAMP NULL DEFAULT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_recovery_user (user_id),
    FOREIGN KEY (user_id) REFERENCES allusers(id) ON DELETE CASCADE
) ENGINE=InnoDB;