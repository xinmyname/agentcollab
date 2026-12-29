package main

import "time"

// Limits controls TTLs, payload sizes, counts, and rate limits for the relay.
type Limits struct {
	JoinCodeTTL           time.Duration
	SessionTTL            time.Duration
	Retention             time.Duration
	MessageBytes          int
	// StoredMessageChars is Table Storage's limit for one string property (UTF-16 code units).
	// Masking can make a message longer than it was sent.
	StoredMessageChars    int
	AttachmentBytes       int
	// StoredAttachmentBytes caps the post-redaction size of an attachment.
	// Masking can make a file larger than it was sent, but not by this much unless it was crafted to.
	StoredAttachmentBytes int
	TitleBytes            int
	MessagesPerSession    int
	AttachmentsPerSession int
	MaxWaitSeconds        int
	PollInterval          time.Duration
	JoinAttemptsPerMinute int
}

// DefaultLimits returns the production relay limits.
func DefaultLimits() Limits {
	return Limits{
		JoinCodeTTL:           15 * time.Minute,
		SessionTTL:            24 * time.Hour,
		Retention:             30 * 24 * time.Hour,
		MessageBytes:          16 * 1024,
		StoredMessageChars:    32 * 1024,
		AttachmentBytes:       5 * 1024 * 1024,
		StoredAttachmentBytes: 10 * 1024 * 1024,
		TitleBytes:            200,
		MessagesPerSession:    1000,
		AttachmentsPerSession: 50,
		MaxWaitSeconds:        25,
		PollInterval:          time.Second,
		JoinAttemptsPerMinute: 10,
	}
}
