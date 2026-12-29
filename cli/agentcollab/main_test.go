package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
)

const testSessionID = "0123456789abcdef"

type recordedReq struct {
	method string
	path   string
	body   string
}

type cliTestEnv struct {
	bin      string
	server   *httptest.Server
	home     string
	mu       sync.Mutex
	requests []recordedReq
	reply    any
}

func buildCLI(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "agentcollab")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, out)
	}
	return bin
}

func newTestEnv(t *testing.T, bin string) *cliTestEnv {
	t.Helper()
	env := &cliTestEnv{
		bin:   bin,
		home:  t.TempDir(),
		reply: map[string]any{},
	}
	env.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		env.mu.Lock()
		env.requests = append(env.requests, recordedReq{
			method: r.Method,
			path:   r.URL.RequestURI(),
			body:   string(body),
		})
		reply := env.reply
		env.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(reply)
	}))
	t.Cleanup(env.server.Close)
	return env
}

func (e *cliTestEnv) run(args []string, stdin string) (int, string, string) {
	cmd := exec.Command(e.bin, args...)
	cmd.Env = append(os.Environ(), "AGENTCOLLAB_HOME="+e.home)
	cmd.Stdin = strings.NewReader(stdin)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	err := cmd.Run()
	code := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		} else {
			code = 1
		}
	}
	return code, out.String(), errBuf.String()
}

func (e *cliTestEnv) initCLI(t *testing.T) (string, string) {
	t.Helper()
	code, out, errOut := e.run([]string{"init", "--url", e.server.URL}, "")
	if code != 0 {
		t.Fatalf("init failed (%d): %s", code, errOut)
	}
	return out, errOut
}

func TestCLI(t *testing.T) {
	bin := buildCLI(t)

	t.Run("init accepts https anywhere and http only on this computer", func(t *testing.T) {
		env := newTestEnv(t, bin)
		bad := []string{"http://relay.test", "ftp://localhost", "file:///etc/passwd", "localhost:7071", "nonsense"}
		for _, addr := range bad {
			if code, _, _ := env.run([]string{"init", "--url", addr}, ""); code != 1 {
				t.Errorf("expected failure for %q, got %d", addr, code)
			}
		}
		if _, err := os.Stat(filepath.Join(env.home, "config.json")); !os.IsNotExist(err) {
			t.Fatal("config.json should not exist after failed inits")
		}
		good := []string{"https://relay.test", "http://localhost:7071", "http://127.0.0.1:7071", "http://[::1]:7071"}
		for _, addr := range good {
			if code, _, errOut := env.run([]string{"init", "--url", addr}, ""); code != 0 {
				t.Errorf("expected success for %q, got %d: %s", addr, code, errOut)
			}
		}
	})

	t.Run("init keeps the key when the address changes, and never prints it", func(t *testing.T) {
		env := newTestEnv(t, bin)
		firstOut, _ := env.initCLI(t)
		rawCfg, err := os.ReadFile(filepath.Join(env.home, "config.json"))
		if err != nil {
			t.Fatal(err)
		}
		var cfg configData
		if err := json.Unmarshal(rawCfg, &cfg); err != nil {
			t.Fatal(err)
		}
		code, secondOut, errOut := env.run([]string{"init", "--url", "https://relay.test"}, "")
		if code != 0 {
			t.Fatalf("second init failed: %s", errOut)
		}
		var r1, r2 struct {
			Hash string `json:"admin_key_sha256"`
		}
		_ = json.Unmarshal([]byte(firstOut), &r1)
		_ = json.Unmarshal([]byte(secondOut), &r2)
		if r1.Hash == "" || r1.Hash != r2.Hash {
			t.Fatalf("hashes differed: %q vs %q", r1.Hash, r2.Hash)
		}
		if strings.Contains(firstOut+secondOut, cfg.AdminKey) {
			t.Fatal("admin key leaked to stdout")
		}
	})

	t.Run("send takes text that starts with a dash, and text from stdin", func(t *testing.T) {
		env := newTestEnv(t, bin)
		env.initCLI(t)
		for _, text := range []string{"- item 1", "--wait", "-x"} {
			if code, _, errOut := env.run([]string{"send", testSessionID, text}, ""); code != 0 {
				t.Fatalf("send %q failed: %s", text, errOut)
			}
		}
		if code, _, errOut := env.run([]string{"send", testSessionID, "--", "- item 2"}, ""); code != 0 {
			t.Fatalf("send with -- failed: %s", errOut)
		}
		if code, _, errOut := env.run([]string{"send", testSessionID}, "from `stdin`"); code != 0 {
			t.Fatalf("send stdin failed: %s", errOut)
		}
		want := []string{"- item 1", "--wait", "-x", "- item 2", "from `stdin`"}
		if len(env.requests) != len(want) {
			t.Fatalf("got %d requests, want %d", len(env.requests), len(want))
		}
		for i, w := range want {
			if env.requests[i].body != w {
				t.Errorf("req[%d]: got %q, want %q", i, env.requests[i].body, w)
			}
		}
	})

	t.Run("bad arguments fail without contacting the relay", func(t *testing.T) {
		env := newTestEnv(t, bin)
		env.initCLI(t)
		cases := []struct {
			args []string
			want *regexp.Regexp
		}{
			{[]string{"send", testSessionID, "hello", "world"}, regexp.MustCompile(`quotes around the text`)},
			{[]string{"create", "Checkout", "page", "hangs"}, regexp.MustCompile(`quotes around the text`)},
			{[]string{"close", testSessionID, testSessionID}, regexp.MustCompile(`Too many arguments`)},
			{[]string{"list", "x"}, regexp.MustCompile(`Too many arguments`)},
			{[]string{"create"}, regexp.MustCompile(`Missing TITLE`)},
			{[]string{"close"}, regexp.MustCompile(`Missing SESSION`)},
			{[]string{"close", "../x"}, regexp.MustCompile(`not a session ID`)},
			{[]string{"recv", testSessionID, "--wait", "soon"}, regexp.MustCompile(`whole number`)},
			{[]string{"recv", testSessionID, "--bogus"}, regexp.MustCompile(`Unknown option`)},
			{[]string{"download", testSessionID, testSessionID}, regexp.MustCompile(`--out`)},
			{[]string{"nonsense"}, regexp.MustCompile(`Unknown command`)},
		}
		for _, tc := range cases {
			code, _, errOut := env.run(tc.args, "")
			if code != 1 {
				t.Errorf("%v: got exit %d, want 1", tc.args, code)
			}
			if !tc.want.MatchString(errOut) {
				t.Errorf("%v: stderr %q did not match %s", tc.args, errOut, tc.want)
			}
		}
		if len(env.requests) != 0 {
			t.Fatalf("unexpected relay requests: %+v", env.requests)
		}
	})

	t.Run("help works everywhere, and commands need init first", func(t *testing.T) {
		env := newTestEnv(t, bin)
		for _, args := range [][]string{{}, {"--help"}, {"-h"}, {"send", "--help"}} {
			_, out, _ := env.run(args, "")
			if !strings.HasPrefix(out, "Usage:") {
				t.Errorf("%v: expected Usage:, got %q", args, out)
			}
		}
		_, _, errOut := env.run([]string{"list"}, "")
		if !strings.Contains(errOut, "Not set up yet") {
			t.Errorf("expected Not set up yet, got %q", errOut)
		}
	})

	t.Run("recv remembers its position, and --after leaves it alone", func(t *testing.T) {
		env := newTestEnv(t, bin)
		env.initCLI(t)
		msg := map[string]any{"seq": 4, "at": "", "from": "guest", "kind": "text", "text": "hi"}
		env.reply = map[string]any{"state": "open", "next": 4, "messages": []any{msg}}
		env.run([]string{"recv", testSessionID}, "")
		env.reply = map[string]any{"state": "open", "next": 99, "messages": []any{}}
		env.run([]string{"recv", testSessionID, "--after", "99"}, "")
		env.run([]string{"recv", testSessionID, "--after", "0"}, "")
		env.reply = map[string]any{"state": "open", "next": 4, "messages": []any{}}
		env.run([]string{"recv", testSessionID}, "")

		reAfter := regexp.MustCompile(`after=(\d+)`)
		want := []string{"0", "99", "0", "4"}
		if len(env.requests) != len(want) {
			t.Fatalf("got %d requests, want %d", len(env.requests), len(want))
		}
		for i, w := range want {
			m := reAfter.FindStringSubmatch(env.requests[i].path)
			if m == nil || m[1] != w {
				t.Errorf("req[%d] path=%q: want after=%s", i, env.requests[i].path, w)
			}
		}
	})

	t.Run("invisible characters are escaped by recv and removed from the transcript", func(t *testing.T) {
		env := newTestEnv(t, bin)
		env.initCLI(t)
		text := "seen\U000e0068\u200b\u202e\u009b 👩‍💻"
		env.reply = map[string]any{
			"title": "T\U000e0068",
			"state": "open",
			"next":  1,
			"messages": []any{
				map[string]any{"seq": 1, "at": "", "from": "guest", "kind": "text", "text": text},
			},
		}
		code, out, errOut := env.run([]string{"recv", testSessionID}, "")
		if code != 0 {
			t.Fatalf("recv failed: %s", errOut)
		}
		if !strings.Contains(out, `seen\udb40\udc68\u200b\u202e\u009b 👩‍💻`) {
			t.Fatalf("expected escaped invisible chars in %q", out)
		}
		var parsed batchResponse
		if err := json.Unmarshal([]byte(out), &parsed); err != nil {
			t.Fatal(err)
		}
		if parsed.Messages[0].Text != text {
			t.Fatalf("round-tripped text mismatch: got %q, want %q", parsed.Messages[0].Text, text)
		}
		code, transcript, errOut := env.run([]string{"transcript", testSessionID}, "")
		if code != 0 {
			t.Fatalf("transcript failed: %s", errOut)
		}
		if !strings.HasPrefix(transcript, "# T\n") || !strings.Contains(transcript, "> seen 👩‍💻\n") {
			t.Fatalf("unexpected transcript: %q", transcript)
		}
	})
}
