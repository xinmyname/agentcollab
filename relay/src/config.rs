const MINUTE: i64 = 60_000;
const DAY: i64 = 24 * 60 * MINUTE;

#[derive(Clone)]
pub struct Limits {
    pub join_code_ttl_ms: i64,
    pub session_ttl_ms: i64,
    pub retention_ms: i64,
    pub message_bytes: usize,
    /// Table Storage's limit for one string property, in UTF-16 units. Masking can make a message longer
    /// than it was sent.
    pub stored_message_units: usize,
    pub attachment_bytes: usize,
    /// Masking can make a file larger than it was sent, but not by this much unless it was crafted to.
    pub stored_attachment_bytes: usize,
    pub title_bytes: usize,
    pub messages_per_session: u64,
    pub attachments_per_session: u64,
    pub max_wait_seconds: u64,
    pub poll_interval_ms: u64,
    pub join_attempts_per_minute: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            join_code_ttl_ms: 15 * MINUTE,
            session_ttl_ms: DAY,
            retention_ms: 30 * DAY,
            message_bytes: 16 * 1024,
            stored_message_units: 32 * 1024,
            attachment_bytes: 5 * 1024 * 1024,
            stored_attachment_bytes: 10 * 1024 * 1024,
            title_bytes: 200,
            messages_per_session: 1000,
            attachments_per_session: 50,
            max_wait_seconds: 25,
            poll_interval_ms: 1000,
            join_attempts_per_minute: 10,
        }
    }
}
