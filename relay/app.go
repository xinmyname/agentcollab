package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// AppOptions configures the relay HTTP application.
type AppOptions struct {
	Store             Store
	AdminKeyHash      string
	GuestInstructions string
	// BaseURL is the public origin of the relay. Falls back to the request's own origin.
	BaseURL string
	Now     func() time.Time
	Limits  *Limits
	OnError func(error)
}

// App handles all relay HTTP requests and scheduled retention purges.
type App struct {
	store             Store
	adminKeyHash      string
	guestInstructions string
	baseURL           string
	now               func() time.Time
	limits            Limits
	onError           func(error)

	joinMu       sync.Mutex
	joinWindow   int64
	joinAttempts map[string]int

	// masking lets one attachment through at a time. Masking a crafted HAR file takes most of the memory
	// that the smallest instance has to spare.
	masking chan struct{}
}

type httpError struct {
	status  int
	code    string
	message string
}

func (e *httpError) Error() string { return e.message }

func errHTTP(status int, code, message string) *httpError {
	return &httpError{status: status, code: code, message: message}
}

func errUnauthorized() *httpError {
	return errHTTP(http.StatusUnauthorized, "unauthorized", "Missing or invalid credentials.")
}

var (
	reBearerHeader = regexp.MustCompile(`(?i)^Bearer (\S+)$`)
	reHex16        = regexp.MustCompile(`^[0-9a-f]{16}$`)
	reJoinCodeFmt  = regexp.MustCompile(`^([0-9a-f]{16})-([0-9a-f]{32})$`)
	reIPv4Port     = regexp.MustCompile(`^(\d+\.\d+\.\d+\.\d+):\d+$`)
	reIPv6Bracket  = regexp.MustCompile(`^\[(.*)\](?::\d+)?$`)
	reBadFileChars = regexp.MustCompile(`[^\w.() -]`)
	reLeadingDots  = regexp.MustCompile(`^[.\s]+`)
	reDigitsOnly   = regexp.MustCompile(`^\d+$`)
)

const isoTimeFormat = "2006-01-02T15:04:05.000Z"

func formatISO(t time.Time) string {
	return t.UTC().Format(isoTimeFormat)
}

func parseISO(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

// withoutPort drops the port from "1.2.3.4:80" or "[::1]:80". A bare IPv6 address has no port to drop.
func withoutPort(address string) string {
	if m := reIPv4Port.FindStringSubmatch(address); m != nil {
		return m[1]
	}
	if m := reIPv6Bracket.FindStringSubmatch(address); m != nil {
		return m[1]
	}
	return address
}

func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		n += utf16.RuneLen(r)
	}
	return n
}

func NewApp(opts AppOptions) *App {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	lim := DefaultLimits()
	if opts.Limits != nil {
		lim = *opts.Limits
	}
	onErr := opts.OnError
	if onErr == nil {
		onErr = func(err error) { log.Printf("relay error: %v", err) }
	}
	return &App{
		store:             opts.Store,
		adminKeyHash:      opts.AdminKeyHash,
		guestInstructions: opts.GuestInstructions,
		baseURL:           opts.BaseURL,
		now:               now,
		limits:            lim,
		onError:           onErr,
		joinAttempts:      make(map[string]int),
		masking:           make(chan struct{}, 1),
	}
}

func setBaseHeaders(h http.Header) {
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'")
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(body)
	setBaseHeaders(w.Header())
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

// --- Access control ----------------------------------------------------------

func bearerToken(r *http.Request) string {
	m := reBearerHeader.FindStringSubmatch(r.Header.Get("Authorization"))
	if m == nil {
		return ""
	}
	return m[1]
}

func (a *App) requireDeveloper(r *http.Request) error {
	if !matches(bearerToken(r), a.adminKeyHash) {
		return errUnauthorized()
	}
	return nil
}

func (a *App) sessionState(s Session) string {
	if s.Status == "open" && !parseISO(s.ExpiresAt).After(a.now()) {
		return "expired"
	}
	return s.Status
}

func (a *App) requireOpen(s Session) error {
	current := a.sessionState(s)
	if current != "open" {
		return errHTTP(http.StatusGone, "session_"+current, fmt.Sprintf("This session is %s.", current))
	}
	return nil
}

type authResult struct {
	session Session
	etag    string
	party   Party
}

// authorize identifies the caller. A guest loses all access as soon as the session closes or expires.
func (a *App) authorize(ctx context.Context, r *http.Request, id string) (*authResult, error) {
	secret := bearerToken(r)
	if matches(secret, a.adminKeyHash) {
		found, err := a.store.Get(ctx, id)
		if err != nil {
			return nil, err
		}
		if found == nil {
			return nil, errHTTP(http.StatusNotFound, "not_found", "No such session.")
		}
		return &authResult{session: found.Session, etag: found.ETag, party: PartyDeveloper}, nil
	}
	if secret == "" {
		return nil, errUnauthorized()
	}
	found, err := a.store.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if found == nil || !matches(secret, found.Session.GuestHash) {
		return nil, errUnauthorized()
	}
	if err := a.requireOpen(found.Session); err != nil {
		return nil, err
	}
	return &authResult{session: found.Session, etag: found.ETag, party: PartyGuest}, nil
}

// --- Helpers -----------------------------------------------------------------

func readBody(r *http.Request, max int, hint string) ([]byte, error) {
	tooLarge := func() error {
		return errHTTP(http.StatusRequestEntityTooLarge, "too_large", fmt.Sprintf("The limit is %d bytes.%s", max, hint))
	}
	if r.ContentLength > int64(max) {
		return nil, tooLarge()
	}
	if r.Body == nil {
		return nil, errHTTP(http.StatusBadRequest, "empty_body", "The request body is empty.")
	}
	// Stop reading as soon as the limit is passed.
	data, err := io.ReadAll(io.LimitReader(r.Body, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > max {
		return nil, tooLarge()
	}
	if len(data) == 0 {
		return nil, errHTTP(http.StatusBadRequest, "empty_body", "The request body is empty.")
	}
	return data, nil
}

func readText(r *http.Request, max int, hint string) (string, error) {
	data, err := readBody(r, max, hint)
	if err != nil {
		return "", err
	}
	if !utf8.Valid(data) {
		return "", errHTTP(http.StatusBadRequest, "invalid_encoding", "The request body must be UTF-8 text.")
	}
	// Some tools, such as Windows PowerShell, start UTF-8 files with a byte-order mark.
	return strings.TrimPrefix(string(data), "\uFEFF"), nil
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// appendMessage applies change to the session and appends the message it returns, retrying when
// another writer gets in first. change runs against fresh state on every attempt.
func (a *App) appendMessage(ctx context.Context, id string, change func(s *Session) (Message, error)) (Session, error) {
	for attempt := 0; attempt < 10; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(rand.Float64()*50*float64(attempt)) * time.Millisecond
			if err := sleepContext(ctx, backoff); err != nil {
				return Session{}, err
			}
		}
		found, err := a.store.Get(ctx, id)
		if err != nil {
			return Session{}, err
		}
		if found == nil {
			return Session{}, errHTTP(http.StatusNotFound, "not_found", "No such session.")
		}
		sess := found.Session
		msg, err := change(&sess)
		if err != nil {
			return Session{}, err
		}
		sess.LastSeq++
		msg.Seq = sess.LastSeq
		msg.At = formatISO(a.now())
		err = a.store.Commit(ctx, sess, found.ETag, msg)
		if err == nil {
			return sess, nil
		}
		if !errors.Is(err, ErrConflict) {
			return Session{}, err
		}
	}
	return Session{}, errHTTP(http.StatusServiceUnavailable, "busy", "The session is busy. Try again.")
}

func (a *App) requireCapacity(s Session) error {
	if err := a.requireOpen(s); err != nil {
		return err
	}
	if s.LastSeq >= a.limits.MessagesPerSession {
		return errHTTP(http.StatusTooManyRequests, "message_limit", "This session has reached its message limit.")
	}
	return nil
}

// requireSameGuest re-checks the guest's token at write time, in case it was replaced since authorize.
func requireSameGuest(r *http.Request, party Party, s Session) error {
	if party == PartyGuest && !matches(bearerToken(r), s.GuestHash) {
		return errUnauthorized()
	}
	return nil
}

type sessionView struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	State       string `json:"state"`
	CreatedAt   string `json:"createdAt"`
	ExpiresAt   string `json:"expiresAt"`
	GuestJoined bool   `json:"guestJoined"`
	Messages    int    `json:"messages"`
}

func (a *App) view(s Session) sessionView {
	return sessionView{
		ID:          s.ID,
		Title:       s.Title,
		State:       a.sessionState(s),
		CreatedAt:   s.CreatedAt,
		ExpiresAt:   s.ExpiresAt,
		GuestJoined: s.GuestHash != "",
		Messages:    s.LastSeq,
	}
}

type inviteResponse struct {
	sessionView
	JoinCode      string `json:"joinCode"`
	JoinExpiresAt string `json:"joinExpiresAt"`
}

func (a *App) limitJoins(r *http.Request) error {
	a.joinMu.Lock()
	defer a.joinMu.Unlock()

	window := a.now().UnixMilli() / 60_000
	if window != a.joinWindow {
		a.joinWindow = window
		clear(a.joinAttempts)
	}
	// Azure's front end appends the real client address last; earlier entries can be forged.
	client := "local"
	// They can also arrive as separate header lines.
	if xff := strings.Join(r.Header.Values("X-Forwarded-For"), ","); xff != "" {
		parts := strings.Split(xff, ",")
		client = withoutPort(strings.TrimSpace(parts[len(parts)-1]))
	}
	a.joinAttempts[client]++
	if a.joinAttempts[client] > a.limits.JoinAttemptsPerMinute {
		return errHTTP(http.StatusTooManyRequests, "rate_limited", "Too many join attempts. Wait a minute.")
	}
	return nil
}

// --- Endpoints ---------------------------------------------------------------

func (a *App) createSession(w http.ResponseWriter, r *http.Request) error {
	if err := a.requireDeveloper(r); err != nil {
		return err
	}
	rawTitle, err := readText(r, a.limits.TitleBytes, "")
	if err != nil {
		return err
	}
	title := strings.TrimSpace(stripInvisible(rawTitle))
	if title == "" {
		return errHTTP(http.StatusBadRequest, "invalid_title", "The title is blank.")
	}
	id := newID()
	secret := newJoinSecret()
	now := a.now()
	sess := Session{
		ID:            id,
		Title:         title,
		Status:        "open",
		CreatedAt:     formatISO(now),
		ExpiresAt:     formatISO(now.Add(a.limits.SessionTTL)),
		JoinHash:      sha256Hex(secret),
		JoinExpiresAt: formatISO(now.Add(a.limits.JoinCodeTTL)),
		GuestHash:     "",
		LastSeq:       0,
		Attachments:   0,
	}
	if err := a.store.Create(r.Context(), sess); err != nil {
		return err
	}
	writeJSON(w, http.StatusCreated, inviteResponse{
		sessionView:   a.view(sess),
		JoinCode:      id + "-" + secret,
		JoinExpiresAt: sess.JoinExpiresAt,
	})
	return nil
}

// reinvite issues a fresh join code and cuts off any guest who already joined.
func (a *App) reinvite(w http.ResponseWriter, r *http.Request, id string) error {
	if err := a.requireDeveloper(r); err != nil {
		return err
	}
	secret := newJoinSecret()
	sess, err := a.appendMessage(r.Context(), id, func(s *Session) (Message, error) {
		if err := a.requireCapacity(*s); err != nil {
			return Message{}, err
		}
		s.JoinHash = sha256Hex(secret)
		s.JoinExpiresAt = formatISO(a.now().Add(a.limits.JoinCodeTTL))
		s.GuestHash = ""
		return Message{
			From: PartySystem,
			Kind: "event",
			Text: "The developer issued a new join code. Earlier guest access was revoked.",
		}, nil
	})
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusCreated, inviteResponse{
		sessionView:   a.view(sess),
		JoinCode:      id + "-" + secret,
		JoinExpiresAt: sess.JoinExpiresAt,
	})
	return nil
}

func (a *App) join(w http.ResponseWriter, r *http.Request) error {
	if err := a.limitJoins(r); err != nil {
		return err
	}
	raw, err := readText(r, 200, "")
	if err != nil {
		return err
	}
	code := strings.TrimSpace(raw)
	invalid := func() error {
		return errHTTP(http.StatusForbidden, "invalid_code", "The join code is invalid, expired or already used. Ask the developer for a new one.")
	}
	m := reJoinCodeFmt.FindStringSubmatch(code)
	if m == nil {
		return invalid()
	}
	id, secret := m[1], m[2]
	found, err := a.store.Get(r.Context(), id)
	if err != nil {
		return err
	}
	if found == nil {
		return invalid()
	}
	token := newToken()
	sess, err := a.appendMessage(r.Context(), id, func(s *Session) (Message, error) {
		if a.sessionState(*s) != "open" || !matches(secret, s.JoinHash) || !parseISO(s.JoinExpiresAt).After(a.now()) {
			return Message{}, invalid()
		}
		s.JoinHash = ""
		s.GuestHash = sha256Hex(token)
		return Message{From: PartySystem, Kind: "event", Text: "The guest agent joined."}, nil
	})
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sessionId": id,
		"token":     token,
		"title":     sess.Title,
		"expiresAt": sess.ExpiresAt,
	})
	return nil
}

func (a *App) postMessage(w http.ResponseWriter, r *http.Request, id string) error {
	auth, err := a.authorize(r.Context(), r, id)
	if err != nil {
		return err
	}
	raw, err := readText(r, a.limits.MessageBytes, " Send longer content as an attachment.")
	if err != nil {
		return err
	}
	text := redactText(raw)
	if text == "" {
		return errHTTP(http.StatusBadRequest, "empty_body", "The message has no visible text.")
	}
	if utf16Len(text) > a.limits.StoredMessageChars {
		return errHTTP(http.StatusRequestEntityTooLarge, "too_large", "The message is too long once its secrets are masked. Send it as an attachment.")
	}
	sess, err := a.appendMessage(r.Context(), id, func(s *Session) (Message, error) {
		if err := a.requireCapacity(*s); err != nil {
			return Message{}, err
		}
		if err := requireSameGuest(r, auth.party, *s); err != nil {
			return Message{}, err
		}
		return Message{From: auth.party, Kind: "text", Text: text}, nil
	})
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusCreated, map[string]any{"seq": sess.LastSeq})
	return nil
}

// parseQuery is a lenient url.ParseQuery, which drops any parameter containing ";" or a stray "%".
// Guests build URLs by hand, so accept those characters as they are.
func parseQuery(raw string) url.Values {
	query := url.Values{}
	for _, pair := range strings.Split(raw, "&") {
		if pair == "" {
			continue
		}
		key, value, _ := strings.Cut(pair, "=")
		key = unescapeLenient(key)
		query[key] = append(query[key], unescapeLenient(value))
	}
	return query
}

func unescapeLenient(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '+':
			b.WriteByte(' ')
		case s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
			v, _ := strconv.ParseUint(s[i+1:i+3], 16, 8)
			b.WriteByte(byte(v))
			i += 2
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func parseNonNegIntQuery(q url.Values, name string) (int, error) {
	if !q.Has(name) {
		return 0, nil
	}
	raw := strings.TrimSpace(q.Get(name))
	if raw == "" {
		return 0, nil
	}
	if !reDigitsOnly.MatchString(raw) {
		return 0, errHTTP(http.StatusBadRequest, "invalid_query", fmt.Sprintf("%q must be a non-negative integer.", name))
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < 0 {
		return 0, errHTTP(http.StatusBadRequest, "invalid_query", fmt.Sprintf("%q must be a non-negative integer.", name))
	}
	return v, nil
}

// getMessages returns what the other side sent after `after`, holding the request open for up to `wait` seconds.
func (a *App) getMessages(w http.ResponseWriter, r *http.Request, id string, query url.Values) error {
	auth, err := a.authorize(r.Context(), r, id)
	if err != nil {
		return err
	}
	session := auth.session
	party := auth.party
	all := query.Get("all") == "true"

	next, err := parseNonNegIntQuery(query, "after")
	if err != nil {
		return err
	}
	waitSec, err := parseNonNegIntQuery(query, "wait")
	if err != nil {
		return err
	}
	if waitSec > a.limits.MaxWaitSeconds {
		waitSec = a.limits.MaxWaitSeconds
	}
	deadline := time.Now().Add(time.Duration(waitSec) * time.Second)
	messages := []Message{}
	for {
		if session.LastSeq > next {
			batch, err := a.store.Messages(r.Context(), id, next)
			if err != nil {
				return err
			}
			if len(batch) > 0 {
				next = batch[len(batch)-1].Seq
			}
			if all {
				messages = batch
			} else {
				messages = []Message{}
				for _, m := range batch {
					if m.From != party {
						messages = append(messages, m)
					}
				}
			}
		}
		if len(messages) > 0 || a.sessionState(session) != "open" || !time.Now().Before(deadline) {
			break
		}
		remaining := time.Until(deadline)
		delay := a.limits.PollInterval
		if remaining < delay {
			delay = remaining
		}
		if err := sleepContext(r.Context(), delay); err != nil {
			return err
		}
		// Checks access again too, so a guest whose session closes stops here.
		auth, err = a.authorize(r.Context(), r, id)
		if err != nil {
			return err
		}
		session = auth.session
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"state":    a.sessionState(session),
		"next":     next,
		"messages": messages,
	})
	return nil
}

func sanitizeAttachmentName(raw string) string {
	// Split on both '/' and '\' and take the last segment.
	idx := strings.LastIndexAny(raw, `/\`)
	if idx >= 0 {
		raw = raw[idx+1:]
	}
	name := reBadFileChars.ReplaceAllString(raw, "_")
	name = reLeadingDots.ReplaceAllString(name, "")
	if len(name) > 100 {
		name = name[:100]
	}
	return strings.TrimSpace(name)
}

// maskFile runs redactFile, waiting for its turn.
func (a *App) maskFile(ctx context.Context, body []byte) ([]byte, error) {
	select {
	case a.masking <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-a.masking }()
	return redactFile(body)
}

func (a *App) postAttachment(w http.ResponseWriter, r *http.Request, id string, query url.Values) error {
	auth, err := a.authorize(r.Context(), r, id)
	if err != nil {
		return err
	}
	if err := a.requireCapacity(auth.session); err != nil {
		return err
	}
	requireRoom := func(s Session) error {
		if s.Attachments >= a.limits.AttachmentsPerSession {
			return errHTTP(http.StatusTooManyRequests, "attachment_limit", "This session has reached its attachment limit.")
		}
		return nil
	}
	if err := requireRoom(auth.session); err != nil {
		return err
	}
	name := sanitizeAttachmentName(query.Get("name"))
	if name == "" {
		return errHTTP(http.StatusBadRequest, "invalid_name", `Give the file name in the "name" query parameter.`)
	}
	body, err := readBody(r, a.limits.AttachmentBytes, "")
	if err != nil {
		return err
	}
	data, err := a.maskFile(r.Context(), body)
	if err != nil {
		if errors.Is(err, ErrTooComplex) {
			return errHTTP(http.StatusRequestEntityTooLarge, "too_complex", "This HAR file has too many entries to process. Send a smaller part of it.")
		}
		return err
	}
	if len(data) > a.limits.StoredAttachmentBytes {
		return errHTTP(http.StatusRequestEntityTooLarge, "too_large", "The file is too large once its secrets are masked. Send a smaller part of it.")
	}
	attachmentID := newID()
	// From here on, finish even if the client disconnects. Stopping halfway could leave a file that no
	// message points to, or a message whose file has been cleaned up.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), time.Minute)
	defer cancel()
	if err := a.store.PutFile(ctx, id, attachmentID, data); err != nil {
		return err
	}
	sess, err := a.appendMessage(ctx, id, func(s *Session) (Message, error) {
		if err := a.requireCapacity(*s); err != nil {
			return Message{}, err
		}
		if err := requireRoom(*s); err != nil {
			return Message{}, err
		}
		if err := requireSameGuest(r, auth.party, *s); err != nil {
			return Message{}, err
		}
		s.Attachments++
		return Message{
			From:         auth.party,
			Kind:         "attachment",
			Text:         "Attached " + name,
			AttachmentID: attachmentID,
			Name:         name,
			Size:         len(data),
		}, nil
	})
	if err != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Second)
		defer cancel()
		_ = a.store.DeleteFile(cleanup, id, attachmentID)
		return err
	}
	writeJSON(w, http.StatusCreated, map[string]any{"seq": sess.LastSeq, "attachmentId": attachmentID})
	return nil
}

func (a *App) getAttachment(w http.ResponseWriter, r *http.Request, id, fileID string) error {
	if _, err := a.authorize(r.Context(), r, id); err != nil {
		return err
	}
	data, ok, err := a.store.GetFile(r.Context(), id, fileID)
	if err != nil {
		return err
	}
	if !ok {
		return errHTTP(http.StatusNotFound, "not_found", "No such attachment.")
	}
	// Always a download, never rendered: the content is untrusted.
	setBaseHeaders(w.Header())
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
	return nil
}

func (a *App) closeSession(w http.ResponseWriter, r *http.Request, id string) error {
	auth, err := a.authorize(r.Context(), r, id)
	if err != nil {
		return err
	}
	sess, err := a.appendMessage(r.Context(), id, func(s *Session) (Message, error) {
		if err := a.requireOpen(*s); err != nil {
			return Message{}, err
		}
		if err := requireSameGuest(r, auth.party, *s); err != nil {
			return Message{}, err
		}
		s.Status = "closed"
		s.JoinHash = ""
		return Message{
			From: PartySystem,
			Kind: "event",
			Text: fmt.Sprintf("The %s closed the session.", auth.party),
		}, nil
	})
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, a.view(sess))
	return nil
}

func requestOrigin(r *http.Request) string {
	scheme := "https"
	if r.URL.Scheme != "" {
		scheme = r.URL.Scheme
	} else if r.TLS == nil && (strings.HasPrefix(r.Host, "localhost") || strings.HasPrefix(r.Host, "127.0.0.1")) {
		scheme = "http"
	}
	host := r.Host
	if host == "" {
		host = r.URL.Host
	}
	return scheme + "://" + host
}

func splitPath(path string) []string {
	var parts []string
	for _, seg := range strings.Split(path, "/") {
		if seg != "" {
			parts = append(parts, seg)
		}
	}
	return parts
}

func (a *App) route(w http.ResponseWriter, r *http.Request) error {
	parts := splitPath(r.URL.Path)
	n := len(parts)

	if r.Method == http.MethodGet && (n == 0 || (n == 1 && parts[0] == "instructions")) {
		origin := a.baseURL
		if origin == "" {
			origin = requestOrigin(r)
		}
		text := strings.ReplaceAll(a.guestInstructions, "{{RELAY_URL}}", origin)
		setBaseHeaders(w.Header())
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, text)
		return nil
	}
	if r.Method == http.MethodPost && n == 1 && parts[0] == "join" {
		return a.join(w, r)
	}
	if n == 1 && parts[0] == "sessions" {
		if r.Method == http.MethodPost {
			return a.createSession(w, r)
		}
		if r.Method == http.MethodGet {
			if err := a.requireDeveloper(r); err != nil {
				return err
			}
			sessions, err := a.store.List(r.Context())
			if err != nil {
				return err
			}
			views := make([]sessionView, len(sessions))
			for i, s := range sessions {
				views[i] = a.view(s)
			}
			writeJSON(w, http.StatusOK, map[string]any{"sessions": views})
			return nil
		}
	}
	if n >= 2 && n <= 4 && parts[0] == "sessions" && reHex16.MatchString(parts[1]) {
		id := parts[1]
		switch n {
		case 2:
			if r.Method == http.MethodGet {
				auth, err := a.authorize(r.Context(), r, id)
				if err != nil {
					return err
				}
				writeJSON(w, http.StatusOK, a.view(auth.session))
				return nil
			}
			if r.Method == http.MethodDelete {
				if err := a.requireDeveloper(r); err != nil {
					return err
				}
				if err := a.store.Delete(r.Context(), id); err != nil {
					return err
				}
				writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
				return nil
			}
		case 3:
			switch {
			case r.Method == http.MethodPost && parts[2] == "invite":
				return a.reinvite(w, r, id)
			case r.Method == http.MethodPost && parts[2] == "close":
				return a.closeSession(w, r, id)
			case r.Method == http.MethodGet && parts[2] == "messages":
				return a.getMessages(w, r, id, parseQuery(r.URL.RawQuery))
			case r.Method == http.MethodPost && parts[2] == "messages":
				return a.postMessage(w, r, id)
			case r.Method == http.MethodPost && parts[2] == "attachments":
				return a.postAttachment(w, r, id, parseQuery(r.URL.RawQuery))
			}
		case 4:
			if r.Method == http.MethodGet && parts[2] == "attachments" && reHex16.MatchString(parts[3]) {
				return a.getAttachment(w, r, id, parts[3])
			}
		}
	}
	return errHTTP(http.StatusNotFound, "not_found", "No such endpoint. See GET /instructions.")
}

func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := a.route(w, r); err != nil {
		var he *httpError
		if errors.As(err, &he) {
			writeJSON(w, he.status, map[string]any{"error": he.code, "message": he.message})
			return
		}
		a.onError(err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"error":   "internal",
			"message": "The relay hit an unexpected error.",
		})
	}
}

// PurgeResult summarizes a retention purge run.
type PurgeResult struct {
	Purged int
	Failed []string
}

// Purge deletes sessions past the retention period. One failure does not stop the rest.
func (a *App) Purge(ctx context.Context) (PurgeResult, error) {
	all, err := a.store.List(ctx)
	if err != nil {
		return PurgeResult{}, err
	}
	now := a.now()
	var old []Session
	for _, s := range all {
		if !parseISO(s.CreatedAt).Add(a.limits.Retention).After(now) {
			old = append(old, s)
		}
	}
	failed := []string{}
	for _, s := range old {
		if err := a.store.Delete(ctx, s.ID); err != nil {
			failed = append(failed, s.ID)
		}
	}
	return PurgeResult{Purged: len(old) - len(failed), Failed: failed}, nil
}
