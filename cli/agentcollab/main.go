// Developer-side client for the AgentCollab relay. Uses only the Go standard library.
package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"agentcollab/instructions"
)

const helpText = `Usage: agentcollab <command>

  init --url URL            Create the admin key and save the relay address
  create TITLE              Start a session and print the invitation
  invite SESSION            Issue a new join code, so the same user can reconnect.
                            Revokes earlier guest access, but keeps the history visible
  list                      List sessions
  recv SESSION [--wait S]   Print new messages from the guest, waiting up to S seconds
       [--after N]          Read from message N, leaving the saved position as it is
  send SESSION [TEXT]       Send a message (from stdin if TEXT is omitted)
  attach SESSION FILE       Send a file
  download SESSION ID --out FILE
  transcript SESSION        Print the whole conversation as Markdown
  close SESSION             End the session
  delete SESSION            Permanently delete the session and its files
  instructions              Print the instructions for the developer's agent
`

type configData struct {
	URL      string `json:"url"`
	AdminKey string `json:"adminKey"`
}

type message struct {
	Seq          int    `json:"seq"`
	At           string `json:"at"`
	From         string `json:"from"`
	Kind         string `json:"kind"`
	Text         string `json:"text"`
	AttachmentID string `json:"attachmentId,omitempty"`
	Name         string `json:"name,omitempty"`
	Size         int    `json:"size,omitempty"`
}

type batchResponse struct {
	State    string    `json:"state"`
	Next     int       `json:"next"`
	Messages []message `json:"messages"`
}

type inviteResponse struct {
	ID            string `json:"id"`
	Title         string `json:"title"`
	JoinCode      string `json:"joinCode"`
	JoinExpiresAt string `json:"joinExpiresAt"`
}

type sessionInfo struct {
	Title     string `json:"title"`
	State     string `json:"state"`
	CreatedAt string `json:"createdAt"`
}

type userError struct{ msg string }

func (e *userError) Error() string { return e.msg }

func errUser(format string, args ...any) error {
	return &userError{msg: fmt.Sprintf(format, args...)}
}

var (
	reSessionID = regexp.MustCompile(`^[0-9a-f]{16}$`)
	reWholeNum  = regexp.MustCompile(`^\d+$`)
)

func homeDir() string {
	if env := os.Getenv("AGENTCOLLAB_HOME"); env != "" {
		return env
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(".", ".config", "agentcollab")
	}
	return filepath.Join(home, ".config", "agentcollab")
}

func configPath() string { return filepath.Join(homeDir(), "config.json") }
func cursorPath() string { return filepath.Join(homeDir(), "cursors.json") }

func readJSONFile[T any](path string) (T, bool, error) {
	var zero T
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return zero, false, nil
		}
		return zero, false, err
	}
	var out T
	if err := json.Unmarshal(data, &out); err != nil {
		return zero, false, err
	}
	return out, true, nil
}

func writePrivate(path string, value any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(value); err != nil {
		return err
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

func loadConfig() (configData, error) {
	cfg, ok, err := readJSONFile[configData](configPath())
	if err != nil {
		return configData{}, err
	}
	if !ok {
		return configData{}, errUser("Not set up yet. Run: agentcollab init --url URL")
	}
	return cfg, nil
}

var httpClient = &http.Client{
	Timeout: 90 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("redirects are not allowed")
	},
}

func apiCall(method, path string, body []byte) ([]byte, error) {
	cfg, err := loadConfig()
	if err != nil {
		return nil, err
	}
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, cfg.URL+path, bodyReader)
	if err != nil {
		return nil, errUser("Cannot reach the relay at %s: %v", cfg.URL, err)
	}
	req.Header.Set("Authorization", "Bearer "+cfg.AdminKey)
	if body != nil {
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, errUser("Cannot reach the relay at %s: %v", cfg.URL, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var detail struct {
			Message string `json:"message"`
		}
		msg := "Request failed."
		if json.Unmarshal(data, &detail) == nil && detail.Message != "" {
			msg = detail.Message
		}
		return nil, errUser("%s (HTTP %d)", msg, resp.StatusCode)
	}
	return data, nil
}

func apiJSON[T any](method, path string, body []byte) (T, error) {
	var out T
	raw, err := apiCall(method, path, body)
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return out, err
	}
	return out, nil
}

// Characters a terminal does not show, but an agent reading the output would still see:
// tags, zero-width characters and bidirectional controls. Matches relay/redact.go.
func isInvisibleRune(r rune) bool {
	switch {
	case r == 0x00AD, r == 0x200B, r == 0xFEFF:
		return true
	case r >= 0x202A && r <= 0x202E:
		return true
	case r >= 0x2060 && r <= 0x2064:
		return true
	case r >= 0x2066 && r <= 0x2069:
		return true
	case r >= 0xE0000 && r <= 0xE007F:
		return true
	default:
		return false
	}
}

func isUnsafeJSONRune(r rune) bool {
	return (r >= 0x7F && r <= 0x9F) || isInvisibleRune(r)
}

func isUnsafeTextRune(r rune) bool {
	if r <= 0x08 || (r >= 0x0B && r <= 0x1F) {
		return true
	}
	return isUnsafeJSONRune(r)
}

// clean removes control and invisible characters, so guest text cannot drive the terminal or hide anything.
func clean(text string) string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	var b strings.Builder
	b.Grow(len(text))
	for _, r := range text {
		if !isUnsafeTextRune(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// printJSON formats value as indented JSON, escaping C1 controls and invisible characters
// as UTF-16 \uXXXX sequences (encoding/json escapes only C0 controls).
func printJSON(value any) error {
	var raw bytes.Buffer
	enc := json.NewEncoder(&raw)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(value); err != nil {
		return err
	}
	var out strings.Builder
	out.Grow(raw.Len())
	for _, r := range raw.String() {
		if isUnsafeJSONRune(r) {
			for _, u := range utf16.Encode([]rune{r}) {
				fmt.Fprintf(&out, `\u%04x`, u)
			}
		} else {
			out.WriteRune(r)
		}
	}
	_, err := io.WriteString(os.Stdout, out.String())
	return err
}

func printInvite(s inviteResponse) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	fmt.Printf(`Session: %s
Send the text between the lines to the user, privately. The code works once and expires at %s.

----------------------------------------------------------------------
I'd like your help diagnosing a problem with a web application: "%s".
The developer's agent will ask you for information through a relay. Please read the
instructions first, explain to me what will be shared, and join only if I agree.

Instructions: %s/instructions
Join code (single use): %s
----------------------------------------------------------------------
`, s.ID, s.JoinExpiresAt, clean(s.Title), cfg.URL, s.JoinCode)
	return nil
}

func cmdRecv(id string, waitSec int, after *int) (batchResponse, error) {
	cursors, _, err := readJSONFile[map[string]int](cursorPath())
	if err != nil {
		return batchResponse{}, err
	}
	if cursors == nil {
		cursors = map[string]int{}
	}
	deadline := time.Now().Add(time.Duration(waitSec) * time.Second)
	next := cursors[id]
	if after != nil {
		next = *after
	}
	for {
		left := int(math.Ceil(time.Until(deadline).Seconds()))
		if left < 0 {
			left = 0
		}
		if left > 25 {
			left = 25
		}
		batch, err := apiJSON[batchResponse](http.MethodGet, fmt.Sprintf("/sessions/%s/messages?after=%d&wait=%d", id, next, left), nil)
		if err != nil {
			return batchResponse{}, err
		}
		next = batch.Next
		if len(batch.Messages) > 0 || batch.State != "open" || !time.Now().Before(deadline) {
			if after == nil {
				latest, _, err := readJSONFile[map[string]int](cursorPath())
				if err != nil {
					return batchResponse{}, err
				}
				if latest == nil {
					latest = map[string]int{}
				}
				latest[id] = next
				if err := writePrivate(cursorPath(), latest); err != nil {
					return batchResponse{}, err
				}
			}
			return batch, nil
		}
	}
}

func cmdTranscript(id string) error {
	s, err := apiJSON[sessionInfo](http.MethodGet, "/sessions/"+id, nil)
	if err != nil {
		return err
	}
	batch, err := apiJSON[batchResponse](http.MethodGet, "/sessions/"+id+"/messages?after=0&all=true", nil)
	if err != nil {
		return err
	}
	title := strings.ReplaceAll(clean(s.Title), "\n", " ")
	lines := []string{
		"# " + title,
		"",
		fmt.Sprintf("Session %s, %s, created %s", id, s.State, s.CreatedAt),
	}
	for _, m := range batch.Messages {
		file := ""
		if m.AttachmentID != "" {
			file = fmt.Sprintf(" (attachment %s, %d bytes)", m.AttachmentID, m.Size)
		}
		lines = append(lines, "", fmt.Sprintf("## %d. %s, %s", m.Seq, m.From, m.At), "")
		// Quoting every line stops message text from imitating a heading or another speaker.
		for _, line := range strings.Split(clean(m.Text)+file, "\n") {
			lines = append(lines, "> "+line)
		}
	}
	fmt.Println(strings.Join(lines, "\n"))
	return nil
}

func cmdInit(rawURL string) error {
	if rawURL == "" {
		return errUser("Give the relay address: agentcollab init --url URL")
	}
	parsed, err := url.Parse(rawURL)
	host := ""
	if err == nil {
		host = parsed.Hostname()
	}
	local := host == "localhost" || host == "127.0.0.1" || host == "::1"
	valid := err == nil && parsed.Host != "" && (parsed.Scheme == "https" || (parsed.Scheme == "http" && local))
	if !valid {
		return errUser("The relay address must be an https:// URL. Only this computer may use http://.")
	}
	origin := parsed.Scheme + "://" + parsed.Host

	// Keep an existing key, so that changing the address does not lock the developer out.
	existing, ok, err := readJSONFile[configData](configPath())
	if err != nil {
		return err
	}
	adminKey := existing.AdminKey
	if !ok || adminKey == "" {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return err
		}
		adminKey = base64.RawURLEncoding.EncodeToString(buf)
	}
	if err := writePrivate(configPath(), configData{URL: origin, AdminKey: adminKey}); err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(adminKey))
	return printJSON(struct {
		URL            string `json:"url"`
		Config         string `json:"config"`
		AdminKeySHA256 string `json:"admin_key_sha256"`
	}{
		URL:            origin,
		Config:         configPath(),
		AdminKeySHA256: hex.EncodeToString(sum[:]),
	})
}

var (
	commandArity = map[string]int{
		"init": 0, "create": 1, "invite": 1, "list": 0, "recv": 1, "send": 2,
		"attach": 2, "download": 2, "transcript": 1, "close": 1, "delete": 1, "instructions": 0,
	}
	takesText = map[string]bool{"create": true, "send": true}
)

type parsedArgs struct {
	url         string
	wait        string
	hasWait     bool
	after       string
	hasAfter    bool
	out         string
	help        bool
	positionals []string
}

func parseCLIArgs(argv []string) (parsedArgs, error) {
	for _, a := range argv {
		if a == "--help" || a == "-h" {
			return parsedArgs{help: true}, nil
		}
	}
	if len(argv) > 0 && takesText[argv[0]] {
		// These have no options, so text such as "- item" is taken as it is. A "--" separator is allowed.
		var pos []string
		removedSep := false
		for _, a := range argv {
			if !removedSep && a == "--" {
				removedSep = true
				continue
			}
			pos = append(pos, a)
		}
		return parsedArgs{positionals: pos}, nil
	}

	var res parsedArgs
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		if arg == "--" {
			res.positionals = append(res.positionals, argv[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "--") {
			name := arg[2:]
			var val string
			hasEq := false
			if eq := strings.IndexByte(name, '='); eq >= 0 {
				val = name[eq+1:]
				name = name[:eq]
				hasEq = true
			}
			switch name {
			case "url", "wait", "after", "out":
				if !hasEq {
					if i+1 >= len(argv) {
						return res, errUser("Option --%s requires a value.", name)
					}
					i++
					val = argv[i]
				}
				switch name {
				case "url":
					res.url = val
				case "wait":
					res.wait = val
					res.hasWait = true
				case "after":
					res.after = val
					res.hasAfter = true
				case "out":
					res.out = val
				}
			default:
				return res, errUser("Unknown option: --%s", name)
			}
			continue
		}
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			return res, errUser("Unknown option: %s", arg)
		}
		res.positionals = append(res.positionals, arg)
	}
	return res, nil
}

func run(argv []string) error {
	parsed, err := parseCLIArgs(argv)
	if err != nil {
		return err
	}
	if parsed.help || len(parsed.positionals) == 0 {
		fmt.Print(helpText)
		return nil
	}
	command := parsed.positionals[0]
	args := parsed.positionals[1:]

	need := func(index int, name string) (string, error) {
		if index >= len(args) || args[index] == "" {
			return "", errUser("Missing %s. See: agentcollab --help", name)
		}
		return args[index], nil
	}
	sessionID := func() (string, error) {
		id, err := need(0, "SESSION")
		if err != nil {
			return "", err
		}
		if !reSessionID.MatchString(id) {
			return "", errUser("%q is not a session ID.", id)
		}
		return id, nil
	}
	parseCount := func(name, raw string, present bool) (*int, error) {
		if !present {
			return nil, nil
		}
		if !reWholeNum.MatchString(raw) {
			return nil, errUser("--%s must be a whole number.", name)
		}
		v, err := strconv.Atoi(raw)
		if err != nil {
			return nil, errUser("--%s must be a whole number.", name)
		}
		return &v, nil
	}

	if maxArgs, known := commandArity[command]; known && len(args) > maxArgs {
		hint := ""
		if takesText[command] {
			hint = " Put quotes around the text."
		}
		return errUser("Too many arguments for %q.%s", command, hint)
	}

	switch command {
	case "init":
		return cmdInit(parsed.url)
	case "create":
		title, err := need(0, "TITLE")
		if err != nil {
			return err
		}
		inv, err := apiJSON[inviteResponse](http.MethodPost, "/sessions", []byte(title))
		if err != nil {
			return err
		}
		return printInvite(inv)
	case "invite":
		id, err := sessionID()
		if err != nil {
			return err
		}
		inv, err := apiJSON[inviteResponse](http.MethodPost, "/sessions/"+id+"/invite", nil)
		if err != nil {
			return err
		}
		return printInvite(inv)
	case "list":
		res, err := apiJSON[any](http.MethodGet, "/sessions", nil)
		if err != nil {
			return err
		}
		return printJSON(res)
	case "recv":
		id, err := sessionID()
		if err != nil {
			return err
		}
		waitPtr, err := parseCount("wait", parsed.wait, parsed.hasWait)
		if err != nil {
			return err
		}
		afterPtr, err := parseCount("after", parsed.after, parsed.hasAfter)
		if err != nil {
			return err
		}
		waitSec := 0
		if waitPtr != nil {
			waitSec = *waitPtr
		}
		batch, err := cmdRecv(id, waitSec, afterPtr)
		if err != nil {
			return err
		}
		return printJSON(batch)
	case "send":
		id, err := sessionID()
		if err != nil {
			return err
		}
		var text []byte
		if len(args) >= 2 {
			text = []byte(args[1])
		} else {
			text, err = io.ReadAll(os.Stdin)
			if err != nil {
				return err
			}
		}
		res, err := apiJSON[any](http.MethodPost, "/sessions/"+id+"/messages", text)
		if err != nil {
			return err
		}
		return printJSON(res)
	case "attach":
		id, err := sessionID()
		if err != nil {
			return err
		}
		file, err := need(1, "FILE")
		if err != nil {
			return err
		}
		data, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		q := url.QueryEscape(filepath.Base(file))
		res, err := apiJSON[any](http.MethodPost, "/sessions/"+id+"/attachments?name="+q, data)
		if err != nil {
			return err
		}
		return printJSON(res)
	case "download":
		id, err := sessionID()
		if err != nil {
			return err
		}
		fileID, err := need(1, "ATTACHMENT_ID")
		if err != nil {
			return err
		}
		if parsed.out == "" {
			return errUser("Say where to save it: --out FILE")
		}
		data, err := apiCall(http.MethodGet, "/sessions/"+id+"/attachments/"+url.PathEscape(fileID), nil)
		if err != nil {
			return err
		}
		// O_EXCL refuses to overwrite an existing file.
		f, err := os.OpenFile(parsed.out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		_, writeErr := f.Write(data)
		closeErr := f.Close()
		if writeErr != nil {
			return writeErr
		}
		if closeErr != nil {
			return closeErr
		}
		return printJSON(map[string]string{"saved": parsed.out})
	case "transcript":
		id, err := sessionID()
		if err != nil {
			return err
		}
		return cmdTranscript(id)
	case "close":
		id, err := sessionID()
		if err != nil {
			return err
		}
		res, err := apiJSON[any](http.MethodPost, "/sessions/"+id+"/close", nil)
		if err != nil {
			return err
		}
		return printJSON(res)
	case "delete":
		id, err := sessionID()
		if err != nil {
			return err
		}
		res, err := apiJSON[any](http.MethodDelete, "/sessions/"+id, nil)
		if err != nil {
			return err
		}
		return printJSON(res)
	case "instructions":
		fmt.Print(instructions.Developer)
		return nil
	default:
		return errUser("Unknown command %q.\n\n%s", command, helpText)
	}
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}
