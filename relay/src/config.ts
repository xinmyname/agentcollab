const MINUTE = 60_000;
const DAY = 24 * 60 * MINUTE;

export const limits = {
  joinCodeTtlMs: 15 * MINUTE,
  sessionTtlMs: DAY,
  retentionMs: 30 * DAY,
  messageBytes: 16 * 1024,
  /** Table Storage's limit for one string property. Masking can make a message longer than it was sent. */
  storedMessageChars: 32 * 1024,
  attachmentBytes: 5 * 1024 * 1024,
  /** Masking can make a file larger than it was sent, but not by this much unless it was crafted to. */
  storedAttachmentBytes: 10 * 1024 * 1024,
  titleBytes: 200,
  messagesPerSession: 1000,
  attachmentsPerSession: 50,
  maxWaitSeconds: 25,
  pollIntervalMs: 1000,
  joinAttemptsPerMinute: 10,
};
