USE student_system;

-- Part E: security audit trail. Passwords, authentication tokens, and session IDs are not stored here.
CREATE TABLE IF NOT EXISTS security_audit_log (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    occurred_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    actor_user_id INT NULL,
    actor_role VARCHAR(20) NULL,
    event_type VARCHAR(64) NOT NULL,
    target_student_id INT NULL,
    outcome ENUM('success', 'failure') NOT NULL,
    reason_code VARCHAR(64) NULL,
    http_method VARCHAR(10) NULL,
    request_path VARCHAR(255) NULL,
    INDEX idx_audit_time (occurred_at),
    INDEX idx_audit_actor_time (actor_user_id, occurred_at),
    INDEX idx_audit_event_time (event_type, occurred_at)
) ENGINE=InnoDB;