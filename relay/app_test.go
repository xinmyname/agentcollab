package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const (
	testBlobPort  = 21000
	testQueuePort = 21001
	testTablePort = 21002
	testAccount   = "devstoreaccount1"
	testAcctKey   = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="
	testAdminKey  = "test-admin-key"
)

var (
	testConnection = fmt.Sprintf(
		"DefaultEndpointsProtocol=http;AccountName=%s;AccountKey=%s;BlobEndpoint=http://127.0.0.1:%d/%s;TableEndpoint=http://127.0.0.1:%d/%s;",
		testAccount, testAcctKey, testBlobPort, testAccount, testTablePort, testAccount,
	)

	azuriteOnce sync.Once
	azuriteErr  error
	azuriteCmd  *exec.Cmd
	azuriteDir  string
)

func TestMain(m *testing.M) {
	code := m.Run()
	if azuriteCmd != nil && azuriteCmd.Process != nil {
		// The whole group, because npx runs Azurite in a child that would otherwise keep the ports.
		_ = syscall.Kill(-azuriteCmd.Process.Pid, syscall.SIGKILL)
		_, _ = azuriteCmd.Process.Wait()
	}
	if azuriteDir != "" {
		_ = os.RemoveAll(azuriteDir)
	}
	os.Exit(code)
}

func startAzurite(t *testing.T) {
	t.Helper()
	azuriteOnce.Do(func() {
		dir, err := os.MkdirTemp("", "azurite-")
		if err != nil {
			azuriteErr = err
			return
		}
		azuriteDir = dir
		args := []string{
			"--silent", "--disableTelemetry", "--skipApiVersionCheck",
			"--location", dir,
			"--blobPort", fmt.Sprint(testBlobPort),
			"--queuePort", fmt.Sprint(testQueuePort),
			"--tablePort", fmt.Sprint(testTablePort),
		}
		var cmd *exec.Cmd
		if bin, err := exec.LookPath("azurite"); err == nil {
			cmd = exec.Command(bin, args...)
		} else if npx, err := exec.LookPath("npx"); err == nil {
			cmd = exec.Command(npx, append([]string{"--yes", "azurite"}, args...)...)
		} else {
			azuriteErr = errors.New("azurite not found in PATH (install azurite or ensure npx is available)")
			return
		}
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := cmd.Start(); err != nil {
			azuriteErr = err
			return
		}
		azuriteCmd = cmd
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) {
			up := true
			for _, port := range []int{testBlobPort, testTablePort} {
				conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond)
				if err != nil {
					up = false
					break
				}
				_ = conn.Close()
			}
			if up {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		azuriteErr = errors.New("Azurite did not start within 30s")
	})
	if azuriteErr != nil {
		t.Fatalf("Azurite unavailable: %v", azuriteErr)
	}
}

// hookStore wraps AzureStore so tests can inject concurrency hooks and faults.
type hookStore struct {
	*AzureStore
	onMessages func(ctx context.Context, id string, after int) ([]Message, error)
	onPutFile  func(ctx context.Context, id, fileID string, data []byte) error
	onDelete   func(ctx context.Context, id string) error
}

func (h *hookStore) Messages(ctx context.Context, id string, after int) ([]Message, error) {
	if h.onMessages != nil {
		return h.onMessages(ctx, id, after)
	}
	return h.AzureStore.Messages(ctx, id, after)
}

func (h *hookStore) PutFile(ctx context.Context, id, fileID string, data []byte) error {
	if h.onPutFile != nil {
		return h.onPutFile(ctx, id, fileID, data)
	}
	return h.AzureStore.PutFile(ctx, id, fileID, data)
}

func (h *hookStore) Delete(ctx context.Context, id string) error {
	if h.onDelete != nil {
		return h.onDelete(ctx, id)
	}
	return h.AzureStore.Delete(ctx, id)
}

type appHarness struct {
	t     *testing.T
	store *hookStore
	app   *App
	clock atomic.Int64 // offset in nanoseconds
}

func newHarness(t *testing.T) *appHarness {
	t.Helper()
	startAzurite(t)
	rawStore, err := NewAzureStoreFromEnv(func(k string) string {
		if k == "STORAGE_CONNECTION_STRING" {
			return testConnection
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	h := &appHarness{
		t:     t,
		store: &hookStore{AzureStore: rawStore},
	}
	h.useLimits(nil)
	return h
}

func (h *appHarness) useLimits(modify func(*Limits)) {
	lim := DefaultLimits()
	if modify != nil {
		modify(&lim)
	}
	h.app = NewApp(AppOptions{
		Store:             h.store,
		AdminKeyHash:      sha256Hex(testAdminKey),
		GuestInstructions: "Relay: {{RELAY_URL}}",
		Now: func() time.Time {
			return time.Now().Add(time.Duration(h.clock.Load()))
		},
		Limits: &lim,
	})
}

type callResp struct {
	status  int
	headers http.Header
	raw     []byte
	body    map[string]any
}

func (h *appHarness) call(method, path, token string, body any, headers map[string]string) callResp {
	var reader io.Reader
	switch v := body.(type) {
	case nil:
	case string:
		reader = strings.NewReader(v)
	case []byte:
		reader = bytes.NewReader(v)
	case io.Reader:
		reader = v
	default:
		h.t.Fatalf("unsupported body type %T", body)
	}
	req := httptest.NewRequest(method, "https://relay.test"+path, reader)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.app.ServeHTTP(rec, req)
	raw := rec.Body.Bytes()
	var parsed map[string]any
	if strings.Contains(rec.Header().Get("Content-Type"), "json") {
		_ = json.Unmarshal(raw, &parsed)
	}
	return callResp{status: rec.Code, headers: rec.Header(), raw: raw, body: parsed}
}

func (h *appHarness) open() (id, code string) {
	res := h.call(http.MethodPost, "/sessions", testAdminKey, "Checkout hangs", nil)
	if res.status != 201 {
		h.t.Fatalf("open failed: %d %s", res.status, res.raw)
	}
	return res.body["id"].(string), res.body["joinCode"].(string)
}

func (h *appHarness) joined() (id, code, guest string) {
	id, code = h.open()
	res := h.call(http.MethodPost, "/join", "", code, nil)
	if res.status != 200 {
		h.t.Fatalf("join failed: %d %s", res.status, res.raw)
	}
	return id, code, res.body["token"].(string)
}

func messagesFrom(t *testing.T, body map[string]any) []map[string]any {
	t.Helper()
	raw, ok := body["messages"].([]any)
	if !ok {
		t.Fatalf("missing messages array in %#v", body)
	}
	out := make([]map[string]any, len(raw))
	for i, item := range raw {
		out[i] = item.(map[string]any)
	}
	return out
}

func TestAppFullConversation(t *testing.T) {
	h := newHarness(t)
	id, _, guest := h.joined()
	if r := h.call("POST", "/sessions/"+id+"/messages", guest, "It hangs. Émoji 🙂", nil); r.status != 201 {
		t.Fatalf("post status=%d %s", r.status, r.raw)
	}
	got := h.call("GET", "/sessions/"+id+"/messages?after=0", testAdminKey, nil, nil)
	msgs := messagesFrom(t, got.body)
	if len(msgs) != 2 || msgs[0]["from"] != "system" || msgs[0]["text"] != "The guest agent joined." || msgs[1]["from"] != "guest" || msgs[1]["text"] != "It hangs. Émoji 🙂" {
		t.Fatalf("unexpected messages: %#v", msgs)
	}
	h.call("POST", "/sessions/"+id+"/messages", testAdminKey, "Any console errors?", nil)
	reply := h.call("GET", "/sessions/"+id+"/messages?after=2", guest, nil, nil)
	replyMsgs := messagesFrom(t, reply.body)
	if len(replyMsgs) != 1 || replyMsgs[0]["text"] != "Any console errors?" || int(reply.body["next"].(float64)) != 3 {
		t.Fatalf("unexpected reply: %#v", reply.body)
	}
	everything := h.call("GET", "/sessions/"+id+"/messages?all=true", testAdminKey, nil, nil)
	if len(messagesFrom(t, everything.body)) != 3 {
		t.Fatalf("expected 3 messages, got %#v", everything.body)
	}
}

func TestAppDeveloperEndpointsRejectOthers(t *testing.T) {
	h := newHarness(t)
	id, _, guest := h.joined()
	for _, tok := range []string{"", "wrong", guest} {
		for _, tc := range [][3]string{
			{"POST", "/sessions", "x"},
			{"GET", "/sessions", ""},
			{"DELETE", "/sessions/" + id, ""},
			{"POST", "/sessions/" + id + "/invite", ""},
		} {
			var body any
			if tc[2] != "" {
				body = tc[2]
			}
			if r := h.call(tc[0], tc[1], tok, body, nil); r.status != 401 {
				t.Errorf("%s %s with token %q: got %d, want 401", tc[0], tc[1], tok, r.status)
			}
		}
	}
}

func TestAppNoAdminKeyMeansNoDeveloperAccess(t *testing.T) {
	h := newHarness(t)
	h.app = NewApp(AppOptions{Store: h.store, AdminKeyHash: "", GuestInstructions: ""})
	for _, tok := range []string{"", "undefined"} {
		if r := h.call("GET", "/sessions", tok, nil, nil); r.status != 401 {
			t.Errorf("token %q: got %d, want 401", tok, r.status)
		}
	}
}

func TestAppGuestCannotReachAnotherSession(t *testing.T) {
	h := newHarness(t)
	idA, _, guestA := h.joined()
	idB, _, guestB := h.joined()
	for _, r := range []callResp{
		h.call("GET", "/sessions/"+idB, guestA, nil, nil),
		h.call("GET", "/sessions/"+idB+"/messages", guestA, nil, nil),
		h.call("POST", "/sessions/"+idB+"/messages", guestA, "x", nil),
		h.call("POST", "/sessions/"+idB+"/close", guestA, nil, nil),
	} {
		if r.status != 401 {
			t.Errorf("expected 401, got %d", r.status)
		}
	}
	file := h.call("POST", "/sessions/"+idB+"/attachments?name=a.txt", guestB, "data", nil)
	attID := file.body["attachmentId"].(string)
	if r := h.call("GET", "/sessions/"+idB+"/attachments/"+attID, guestA, nil, nil); r.status != 401 {
		t.Errorf("expected 401, got %d", r.status)
	}
	if r := h.call("GET", "/sessions/"+idA+"/attachments/"+attID, guestA, nil, nil); r.status != 404 {
		t.Errorf("expected 404, got %d", r.status)
	}
	// Whether a session exists is not revealed.
	if r := h.call("GET", "/sessions/0000000000000000", guestA, nil, nil); r.status != 401 {
		t.Errorf("expected 401, got %d", r.status)
	}
}

func TestAppJoinCodeWorksOnceConcurrently(t *testing.T) {
	h := newHarness(t)
	_, code := h.open()
	statuses := make([]int, 6)
	var wg sync.WaitGroup
	for i := range statuses {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			statuses[idx] = h.call("POST", "/join", "", code, nil).status
		}(i)
	}
	wg.Wait()
	sort.Ints(statuses)
	want := []int{200, 403, 403, 403, 403, 403}
	if !reflect.DeepEqual(statuses, want) {
		t.Fatalf("got %v, want %v", statuses, want)
	}
}

func TestAppJoinCodeExpiresAndWrongFails(t *testing.T) {
	h := newHarness(t)
	id, code := h.open()
	if r := h.call("POST", "/join", "", id+"-"+strings.Repeat("0", 32), nil); r.status != 403 {
		t.Fatalf("wrong secret got %d", r.status)
	}
	if r := h.call("POST", "/join", "", "nonsense", nil); r.status != 403 {
		t.Fatalf("nonsense got %d", r.status)
	}
	h.clock.Store(int64(DefaultLimits().JoinCodeTTL + time.Second))
	if r := h.call("POST", "/join", "", code, nil); r.status != 403 {
		t.Fatalf("expired code got %d", r.status)
	}
}

func TestAppJoinAttemptsLimitedPerClient(t *testing.T) {
	h := newHarness(t)
	// Fixed mid-minute time, so attempts cannot straddle two windows.
	nowMs := time.Now().UnixMilli()
	h.clock.Store(int64(time.Duration(60_000-(nowMs%60_000)+5_000) * time.Millisecond))
	attempt := func(ip string) int {
		return h.call("POST", "/join", "", "nonsense", map[string]string{"X-Forwarded-For": "6.6.6.6, " + ip + ":1234"}).status
	}
	for i := 0; i < DefaultLimits().JoinAttemptsPerMinute; i++ {
		if s := attempt("1.1.1.1"); s != 403 {
			t.Fatalf("attempt %d got %d, want 403", i, s)
		}
	}
	if s := attempt("1.1.1.1"); s != 429 {
		t.Fatalf("expected 429, got %d", s)
	}
	if s := attempt("2.2.2.2"); s != 403 {
		t.Fatalf("different IP expected 403, got %d", s)
	}
}

func TestAppNewInvitationRevokesEarlierGuest(t *testing.T) {
	h := newHarness(t)
	id, _, guest := h.joined()
	h.call("POST", "/sessions/"+id+"/messages", testAdminKey, "earlier", nil)
	again := h.call("POST", "/sessions/"+id+"/invite", testAdminKey, nil, nil)
	if again.status != 201 {
		t.Fatalf("reinvite status=%d", again.status)
	}
	if r := h.call("GET", "/sessions/"+id, guest, nil, nil); r.status != 401 {
		t.Fatalf("old guest expected 401, got %d", r.status)
	}
	rejoined := h.call("POST", "/join", "", again.body["joinCode"].(string), nil)
	if rejoined.status != 200 {
		t.Fatalf("rejoin status=%d", rejoined.status)
	}
	history := h.call("GET", "/sessions/"+id+"/messages?all=true", rejoined.body["token"].(string), nil, nil)
	msgs := messagesFrom(t, history.body)
	if len(msgs) < 2 || msgs[0]["text"] != "The guest agent joined." || msgs[1]["text"] != "earlier" {
		t.Fatalf("unexpected history: %#v", msgs)
	}
}

func TestAppClosingEndsGuestAccessKeepsLog(t *testing.T) {
	h := newHarness(t)
	id, _, guest := h.joined()
	h.call("POST", "/sessions/"+id+"/messages", guest, "hello", nil)
	closed := h.call("POST", "/sessions/"+id+"/close", testAdminKey, nil, nil)
	if closed.body["state"] != "closed" {
		t.Fatalf("expected closed, got %#v", closed.body)
	}
	if h.call("GET", "/sessions/"+id+"/messages", guest, nil, nil).status != 410 {
		t.Fatal("guest get expected 410")
	}
	if h.call("POST", "/sessions/"+id+"/messages", guest, "x", nil).status != 410 {
		t.Fatal("guest post expected 410")
	}
	if h.call("POST", "/sessions/"+id+"/messages", testAdminKey, "x", nil).status != 410 {
		t.Fatal("admin post expected 410")
	}
	all := h.call("GET", "/sessions/"+id+"/messages?all=true", testAdminKey, nil, nil)
	if len(messagesFrom(t, all.body)) != 3 {
		t.Fatalf("expected 3 messages, got %#v", all.body)
	}
}

func TestAppGuestCanCloseAndUnusedCodeDies(t *testing.T) {
	h := newHarness(t)
	id, _, guest := h.joined()
	if h.call("POST", "/sessions/"+id+"/close", guest, nil, nil).status != 200 {
		t.Fatal("guest close failed")
	}
	otherID, otherCode := h.open()
	h.call("POST", "/sessions/"+otherID+"/close", testAdminKey, nil, nil)
	if h.call("POST", "/join", "", otherCode, nil).status != 403 {
		t.Fatal("expected 403 for closed session's unused code")
	}
}

func TestAppSessionsExpire(t *testing.T) {
	h := newHarness(t)
	id, _, guest := h.joined()
	h.clock.Store(int64(DefaultLimits().SessionTTL + time.Second))
	if h.call("GET", "/sessions/"+id+"/messages", guest, nil, nil).status != 410 {
		t.Fatal("expected 410 for expired session")
	}
	if state := h.call("GET", "/sessions/"+id, testAdminKey, nil, nil).body["state"]; state != "expired" {
		t.Fatalf("expected expired, got %v", state)
	}
}

func TestAppWaitingReturnsOnOtherSideAndIgnoresOwn(t *testing.T) {
	h := newHarness(t)
	id, _, guest := h.joined()
	started := time.Now()
	ch := make(chan callResp, 1)
	go func() {
		ch <- h.call("GET", "/sessions/"+id+"/messages?after=1&wait=20", testAdminKey, nil, nil)
	}()
	h.call("POST", "/sessions/"+id+"/messages", testAdminKey, "mine", nil)
	time.Sleep(1200 * time.Millisecond)
	h.call("POST", "/sessions/"+id+"/messages", guest, "theirs", nil)
	got := <-ch
	msgs := messagesFrom(t, got.body)
	if len(msgs) != 1 || msgs[0]["text"] != "theirs" || int(got.body["next"].(float64)) != 3 {
		t.Fatalf("unexpected wait result: %#v", got.body)
	}
	if time.Since(started) >= 6*time.Second {
		t.Fatalf("wait took too long: %v", time.Since(started))
	}
}

func TestAppWaitingDeadlineAndClose(t *testing.T) {
	h := newHarness(t)
	id, _, guest := h.joined()
	empty := h.call("GET", "/sessions/"+id+"/messages?after=1&wait=1", guest, nil, nil)
	if empty.status != 200 || len(messagesFrom(t, empty.body)) != 0 || int(empty.body["next"].(float64)) != 1 {
		t.Fatalf("unexpected empty wait: %d %#v", empty.status, empty.body)
	}
	ch := make(chan callResp, 1)
	go func() {
		ch <- h.call("GET", "/sessions/"+id+"/messages?after=1&wait=20", guest, nil, nil)
	}()
	time.Sleep(100 * time.Millisecond)
	h.call("POST", "/sessions/"+id+"/close", testAdminKey, nil, nil)
	if r := <-ch; r.status != 410 {
		t.Fatalf("expected 410 on close while waiting, got %d", r.status)
	}
}

func TestAppConcurrentMessagesInOrder(t *testing.T) {
	h := newHarness(t)
	id, _, guest := h.joined()
	statuses := make([]int, 8)
	var wg sync.WaitGroup
	for i := range statuses {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			tok := testAdminKey
			if idx%2 == 1 {
				tok = guest
			}
			statuses[idx] = h.call("POST", "/sessions/"+id+"/messages", tok, fmt.Sprintf("m%d", idx), nil).status
		}(i)
	}
	wg.Wait()
	for i, s := range statuses {
		if s != 201 {
			t.Fatalf("msg %d status=%d, all=%v", i, s, statuses)
		}
	}
	all := h.call("GET", "/sessions/"+id+"/messages?all=true", testAdminKey, nil, nil)
	msgs := messagesFrom(t, all.body)
	var seqs []int
	for _, m := range msgs {
		seqs = append(seqs, int(m["seq"].(float64)))
	}
	want := []int{1, 2, 3, 4, 5, 6, 7, 8, 9}
	if !reflect.DeepEqual(seqs, want) {
		t.Fatalf("seqs=%v, want %v", seqs, want)
	}
}

func TestAppAttachmentsRoundTripAndSanitizedNames(t *testing.T) {
	h := newHarness(t)
	id, _, guest := h.joined()
	png := []byte{0x89, 0x50, 0x4e, 0x47, 0, 0xff}
	image := h.call("POST", "/sessions/"+id+"/attachments?name=shot.png", guest, png, nil)
	back := h.call("GET", "/sessions/"+id+"/attachments/"+image.body["attachmentId"].(string), testAdminKey, nil, nil)
	if !bytes.Equal(back.raw, png) {
		t.Fatalf("png mismatch: %x vs %x", back.raw, png)
	}
	if back.headers.Get("Content-Disposition") != "attachment" {
		t.Fatalf("missing attachment content-disposition")
	}
	badName := url.QueryEscape("../../.e\nvil.log")
	logRes := h.call("POST", "/sessions/"+id+"/attachments?name="+badName, guest, "DB_PASSWORD=hunter2", nil)
	logBack := h.call("GET", "/sessions/"+id+"/attachments/"+logRes.body["attachmentId"].(string), testAdminKey, nil, nil)
	if string(logBack.raw) != "DB_PASSWORD=[REDACTED]" {
		t.Fatalf("log not redacted: %q", logBack.raw)
	}
	msgs := messagesFrom(t, h.call("GET", "/sessions/"+id+"/messages", testAdminKey, nil, nil).body)
	if len(msgs) != 3 || msgs[1]["name"] != "shot.png" || msgs[2]["name"] != "e_vil.log" {
		t.Fatalf("unexpected attachment names: %#v", msgs)
	}
}

func TestAppMessagesRedactedBeforeStorage(t *testing.T) {
	h := newHarness(t)
	id, _, guest := h.joined()
	h.call("POST", "/sessions/"+id+"/messages", guest, "Cookie: sid=abc123", nil)
	msgs := messagesFrom(t, h.call("GET", "/sessions/"+id+"/messages", testAdminKey, nil, nil).body)
	if msgs[1]["text"] != "Cookie: [REDACTED]" {
		t.Fatalf("got %q", msgs[1]["text"])
	}
}

func TestAppSizeLimitsAndBadInput(t *testing.T) {
	h := newHarness(t)
	id, _, guest := h.joined()
	lim := DefaultLimits()
	path := "/sessions/" + id + "/messages"
	if h.call("POST", path, guest, strings.Repeat("a", lim.MessageBytes), nil).status != 201 {
		t.Fatal("exact limit should succeed")
	}
	if h.call("POST", path, guest, strings.Repeat("a", lim.MessageBytes+1), nil).status != 413 {
		t.Fatal("over limit should 413")
	}
	if h.call("POST", path, guest, "", nil).status != 400 {
		t.Fatal("empty should 400")
	}
	if h.call("POST", path, guest, []byte{0xff, 0xfe}, nil).status != 400 {
		t.Fatal("invalid utf8 should 400")
	}
	if h.call("GET", path+"?after=-1", guest, nil, nil).status != 400 {
		t.Fatal("negative after should 400")
	}
	if h.call("POST", "/sessions/"+id+"/attachments?name=big", guest, make([]byte, lim.AttachmentBytes+1), nil).status != 413 {
		t.Fatal("oversized attachment should 413")
	}
	if h.call("POST", "/sessions/"+id+"/attachments", guest, "x", nil).status != 400 {
		t.Fatal("missing name should 400")
	}
	if h.call("GET", "/sessions/x'%20or%20'1", testAdminKey, nil, nil).status != 404 {
		t.Fatal("invalid session id should 404")
	}
}

func TestAppDeleteAndPurge(t *testing.T) {
	h := newHarness(t)
	id, _, guest := h.joined()
	file := h.call("POST", "/sessions/"+id+"/attachments?name=a.txt", guest, "data", nil)
	if h.call("DELETE", "/sessions/"+id, testAdminKey, nil, nil).status != 200 {
		t.Fatal("delete failed")
	}
	if h.call("GET", "/sessions/"+id, testAdminKey, nil, nil).status != 404 {
		t.Fatal("session still exists")
	}
	if h.call("GET", "/sessions/"+id+"/attachments/"+file.body["attachmentId"].(string), testAdminKey, nil, nil).status != 404 {
		t.Fatal("attachment still exists")
	}
	keptID, _ := h.open()
	res, err := h.app.Purge(context.Background())
	if err != nil || res.Purged != 0 || len(res.Failed) != 0 {
		t.Fatalf("unexpected early purge: %+v err=%v", res, err)
	}
	h.clock.Store(int64(DefaultLimits().Retention + time.Minute))
	res, err = h.app.Purge(context.Background())
	if err != nil || res.Purged < 1 {
		t.Fatalf("expected >= 1 purged: %+v err=%v", res, err)
	}
	if h.call("GET", "/sessions/"+keptID, testAdminKey, nil, nil).status != 404 {
		t.Fatal("kept session should have been purged")
	}
}

func TestAppInstructionsCarryRelayAddress(t *testing.T) {
	h := newHarness(t)
	res := h.call("GET", "/instructions", "", nil, nil)
	if string(res.raw) != "Relay: https://relay.test" {
		t.Fatalf("got %q", res.raw)
	}
}

func TestAppNothingAddedBehindDelete(t *testing.T) {
	h := newHarness(t)
	id, _, guest := h.joined()
	h.call("POST", "/sessions/"+id+"/messages", guest, "hello", nil)
	var late []int
	h.store.AzureStore.afterListMessages = func(ctx context.Context, sid string) {
		// Lands after delete has listed what to remove.
		late = append(late, h.call("POST", "/sessions/"+id+"/messages", testAdminKey, "late", nil).status)
		late = append(late, h.call("POST", "/sessions/"+id+"/attachments?name=a.txt", guest, "late", nil).status)
	}
	if h.call("DELETE", "/sessions/"+id, testAdminKey, nil, nil).status != 200 {
		t.Fatal("delete failed")
	}
	if !reflect.DeepEqual(late, []int{410, 401}) {
		t.Fatalf("late=%v, want [410 401]", late)
	}
	remaining, err := h.store.AzureStore.Messages(context.Background(), id, 0)
	if err != nil || len(remaining) != 0 {
		t.Fatalf("remaining=%v err=%v", remaining, err)
	}
}

func TestAppSimultaneousDeletesSucceed(t *testing.T) {
	h := newHarness(t)
	id, _, guest := h.joined()
	for i := 0; i < 5; i++ {
		h.call("POST", "/sessions/"+id+"/messages", guest, fmt.Sprintf("m%d", i), nil)
	}
	for i := 0; i < 3; i++ {
		h.call("POST", "/sessions/"+id+"/attachments?name=a.txt", guest, "data", nil)
	}
	statuses := make([]int, 5)
	var wg sync.WaitGroup
	for i := range statuses {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			statuses[idx] = h.call("DELETE", "/sessions/"+id, testAdminKey, nil, nil).status
		}(i)
	}
	wg.Wait()
	if !reflect.DeepEqual(statuses, []int{200, 200, 200, 200, 200}) {
		t.Fatalf("statuses=%v", statuses)
	}
	remaining, err := h.store.AzureStore.Messages(context.Background(), id, 0)
	if err != nil || len(remaining) != 0 {
		t.Fatalf("remaining=%v err=%v", remaining, err)
	}
}

func TestAppMaskedMessageTooLongRefused(t *testing.T) {
	h := newHarness(t)
	id, _, guest := h.joined()
	path := "/sessions/" + id + "/messages"
	if s := h.call("POST", path, guest, strings.Repeat("pwd=1 ", 2666), nil).status; s != 413 {
		t.Fatalf("expected 413, got %d", s)
	}
	if s := h.call("POST", path, guest, strings.Repeat("pwd=1 ", 2184), nil).status; s != 201 {
		t.Fatalf("expected 201, got %d", s)
	}
}

func TestAppBlankTitlesAndAttachmentNamesRefused(t *testing.T) {
	h := newHarness(t)
	if h.call("POST", "/sessions", testAdminKey, "  \n ", nil).status != 400 {
		t.Fatal("blank title expected 400")
	}
	id, _, guest := h.joined()
	for _, name := range []string{"%20%20", "..", ".%20."} {
		if s := h.call("POST", "/sessions/"+id+"/attachments?name="+name, guest, "x", nil).status; s != 400 {
			t.Errorf("name=%s: got %d, want 400", name, s)
		}
	}
}

func TestAppJoinLimitsIPv6AndPorts(t *testing.T) {
	h := newHarness(t)
	nowMs := time.Now().UnixMilli()
	h.clock.Store(int64(time.Duration(60_000-(nowMs%60_000)+5_000) * time.Millisecond))
	h.useLimits(func(l *Limits) { l.JoinAttemptsPerMinute = 1 })
	attempt := func(ip string) int {
		return h.call("POST", "/join", "", "nonsense", map[string]string{"X-Forwarded-For": ip}).status
	}
	got := []int{
		attempt("2001:db8::1234"),
		attempt("2001:db8::5678"),
		attempt("[2001:db8::1234]:443"),
		attempt("3.3.3.3:1"),
		attempt("3.3.3.3:2"),
	}
	want := []int{403, 403, 429, 403, 429}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestAppSessionMessageAndAttachmentLimits(t *testing.T) {
	h := newHarness(t)
	h.useLimits(func(l *Limits) {
		l.MessagesPerSession = 3
		l.AttachmentsPerSession = 1
	})
	id, _, guest := h.joined() // Joining is message 1.
	attach := func() callResp { return h.call("POST", "/sessions/"+id+"/attachments?name=a.txt", guest, "x", nil) }
	if attach().status != 201 {
		t.Fatal("first attach should succeed")
	}
	if attach().body["error"] != "attachment_limit" {
		t.Fatal("second attach should hit attachment_limit")
	}
	if h.call("POST", "/sessions/"+id+"/messages", guest, "x", nil).status != 201 {
		t.Fatal("message 3 should succeed")
	}
	if h.call("POST", "/sessions/"+id+"/messages", guest, "x", nil).body["error"] != "message_limit" {
		t.Fatal("message 4 should hit message_limit")
	}
	if h.call("POST", "/sessions/"+id+"/close", guest, nil, nil).status != 200 {
		t.Fatal("close should still succeed at message limit")
	}
}

func TestAppClosedAndExpiredCannotReopenOrCloseAgain(t *testing.T) {
	h := newHarness(t)
	idA, _, _ := h.joined()
	h.call("POST", "/sessions/"+idA+"/close", testAdminKey, nil, nil)
	idB, _, _ := h.joined()
	if h.call("POST", "/sessions/"+idA+"/invite", testAdminKey, nil, nil).status != 410 {
		t.Fatal("invite closed expected 410")
	}
	if h.call("POST", "/sessions/"+idA+"/close", testAdminKey, nil, nil).status != 410 {
		t.Fatal("close closed expected 410")
	}
	h.clock.Store(int64(DefaultLimits().SessionTTL + time.Second))
	if h.call("POST", "/sessions/"+idB+"/invite", testAdminKey, nil, nil).status != 410 {
		t.Fatal("invite expired expected 410")
	}
	if h.call("POST", "/sessions/"+idB+"/close", testAdminKey, nil, nil).status != 410 {
		t.Fatal("close expired expected 410")
	}
}

func TestAppNewInvitationInterruptsWaitingGuest(t *testing.T) {
	h := newHarness(t)
	id, _, guest := h.joined()
	ch := make(chan callResp, 1)
	go func() {
		ch <- h.call("GET", "/sessions/"+id+"/messages?after=1&wait=20", guest, nil, nil)
	}()
	time.Sleep(200 * time.Millisecond)
	h.call("POST", "/sessions/"+id+"/invite", testAdminKey, nil, nil)
	if r := <-ch; r.status != 401 {
		t.Fatalf("expected 401, got %d", r.status)
	}
}

func TestAppFailedAttachmentLeavesNoFileBehind(t *testing.T) {
	h := newHarness(t)
	id, _, guest := h.joined()
	var fileID string
	h.store.onPutFile = func(ctx context.Context, sid, fid string, data []byte) error {
		fileID = fid
		if err := h.store.AzureStore.PutFile(ctx, sid, fid, data); err != nil {
			return err
		}
		if _, ok, _ := h.store.AzureStore.GetFile(ctx, sid, fid); !ok {
			t.Fatal("file should exist right after put")
		}
		h.call("POST", "/sessions/"+id+"/close", testAdminKey, nil, nil)
		return nil
	}
	if s := h.call("POST", "/sessions/"+id+"/attachments?name=a.txt", guest, "x", nil).status; s != 410 {
		t.Fatalf("expected 410, got %d", s)
	}
	if _, ok, _ := h.store.AzureStore.GetFile(context.Background(), id, fileID); ok {
		t.Fatal("file was left behind after failed attachment")
	}
}

func TestAppOneFailedDeleteDoesNotStopPurge(t *testing.T) {
	h := newHarness(t)
	id0, _ := h.open()
	id1, _ := h.open()
	id2, _ := h.open()
	h.store.onDelete = func(ctx context.Context, id string) error {
		if id == id1 {
			return errors.New("storage unavailable")
		}
		return h.store.AzureStore.Delete(ctx, id)
	}
	h.clock.Store(int64(DefaultLimits().Retention + time.Minute))
	res, err := h.app.Purge(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(res.Failed, []string{id1}) {
		t.Fatalf("failed=%v, want [%s]", res.Failed, id1)
	}
	if got, _ := h.store.AzureStore.Get(context.Background(), id0); got != nil {
		t.Fatal("id0 should be deleted")
	}
	if got, _ := h.store.AzureStore.Get(context.Background(), id2); got != nil {
		t.Fatal("id2 should be deleted")
	}
	_ = h.store.AzureStore.Delete(context.Background(), id1)
}

type countingReader struct {
	pulled int
	max    int
}

func (c *countingReader) Read(p []byte) (int, error) {
	if c.pulled >= c.max {
		return 0, io.EOF
	}
	c.pulled++
	n := len(p)
	if n > 1024 {
		n = 1024
	}
	for i := 0; i < n; i++ {
		p[i] = 0
	}
	return n, nil
}

func TestAppOversizedOrUnauthorizedBodiesNotReadThrough(t *testing.T) {
	h := newHarness(t)
	id, _ := h.open()
	send := func(path string, contentLength int64) (int, int) {
		cr := &countingReader{max: 100}
		req := httptest.NewRequest("POST", "https://relay.test"+path, cr)
		req.ContentLength = contentLength
		rec := httptest.NewRecorder()
		h.app.ServeHTTP(rec, req)
		return rec.Code, cr.pulled
	}
	s1, p1 := send("/join", 102400)
	s2, p2 := send("/join", -1)
	s3, p3 := send("/sessions/"+id+"/attachments?name=a", -1)
	if s1 != 413 || s2 != 413 || s3 != 401 {
		t.Fatalf("statuses=%v, want [413 413 401]", []int{s1, s2, s3})
	}
	for _, p := range []int{p1, p2, p3} {
		if p > 3 {
			t.Fatalf("read too many chunks: %d", p)
		}
	}
}

func TestAppAttachmentTooLargeAfterMaskingNotStored(t *testing.T) {
	h := newHarness(t)
	h.useLimits(func(l *Limits) { l.StoredAttachmentBytes = 1000 })
	id, _, guest := h.joined()
	stored := 0
	h.store.onPutFile = func(ctx context.Context, sid, fid string, data []byte) error {
		stored++
		return h.store.AzureStore.PutFile(ctx, sid, fid, data)
	}
	attach := func(body string) callResp {
		return h.call("POST", "/sessions/"+id+"/attachments?name=a.txt", guest, body, nil)
	}
	refused := attach(strings.Repeat("pwd=1 ", 100)) // 600 bytes, 1500 once masked
	if refused.status != 413 || refused.body["error"] != "too_large" || stored != 0 {
		t.Fatalf("refused=%d %v stored=%d", refused.status, refused.body, stored)
	}
	if attach(strings.Repeat("pwd=1 ", 60)).status != 201 || stored != 1 {
		t.Fatalf("expected 201 and stored=1, got stored=%d", stored)
	}
}

func TestAppInvisibleCharsRemovedFromMessagesAndTitles(t *testing.T) {
	h := newHarness(t)
	hidden := "\U000e0068\U000e0069\u200b"
	id, _, guest := h.joined()
	path := "/sessions/" + id + "/messages"
	if h.call("POST", path, guest, hidden, nil).body["error"] != "empty_body" {
		t.Fatal("invisible-only message should be empty_body")
	}
	h.call("POST", path, guest, "seen"+hidden, nil)
	msgs := messagesFrom(t, h.call("GET", path, testAdminKey, nil, nil).body)
	if msgs[len(msgs)-1]["text"] != "seen" {
		t.Fatalf("got %q", msgs[len(msgs)-1]["text"])
	}
	if h.call("POST", "/sessions", testAdminKey, hidden, nil).status != 400 {
		t.Fatal("invisible-only title expected 400")
	}
	created := h.call("POST", "/sessions", testAdminKey, "Checkout"+hidden+" hangs", nil)
	if created.body["title"] != "Checkout hangs" {
		t.Fatalf("created title=%q", created.body["title"])
	}
	cid := created.body["id"].(string)
	if h.call("GET", "/sessions/"+cid, testAdminKey, nil, nil).body["title"] != "Checkout hangs" {
		t.Fatal("get title mismatch")
	}
	if h.call("POST", "/join", "", created.body["joinCode"].(string), nil).body["title"] != "Checkout hangs" {
		t.Fatal("join title mismatch")
	}
}

func TestAppTooComplexHARRefusedAndNotStored(t *testing.T) {
	h := newHarness(t)
	id, _, guest := h.joined()
	stored := 0
	h.store.onPutFile = func(ctx context.Context, sid, fid string, data []byte) error {
		stored++
		return nil
	}
	refused := h.call("POST", "/sessions/"+id+"/attachments?name=x.har", guest, `{"log":[`+strings.Repeat("[],", 300_000)+"0]}", nil)
	if refused.status != 413 || refused.body["error"] != "too_complex" || stored != 0 {
		t.Fatalf("refused=%d %v stored=%d", refused.status, refused.body, stored)
	}
}

func TestAppJoinLimitUsesLastForwardedLine(t *testing.T) {
	h := newHarness(t)
	h.useLimits(func(l *Limits) { l.JoinAttemptsPerMinute = 1 })
	now := time.Now()
	h.app.now = func() time.Time { return now }
	var got []int
	for _, forged := range []string{"6.6.6.6", "7.7.7.7"} {
		req := httptest.NewRequest("POST", "https://relay.test/join", strings.NewReader("nonsense"))
		req.Header.Add("X-Forwarded-For", forged)
		req.Header.Add("X-Forwarded-For", "1.1.1.1:99")
		rec := httptest.NewRecorder()
		h.app.ServeHTTP(rec, req)
		got = append(got, rec.Code)
	}
	if want := []int{403, 429}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestAppJoinCodeWithByteOrderMark(t *testing.T) {
	h := newHarness(t)
	_, code := h.open()
	if res := h.call("POST", "/join", "", "\uFEFF"+code+"\r\n", nil); res.status != 200 {
		t.Fatalf("got %d %s", res.status, res.raw)
	}
}

func TestAppUnencodedAttachmentNames(t *testing.T) {
	h := newHarness(t)
	id, _, guest := h.joined()
	want := []string{"cpu-100_.log", "a_b.log", "my file.log", "x_zz.log", "caf_.log"}
	for _, raw := range []string{"cpu-100%.log", "a;b.log", "my+file%2Elog", "x%zz.log", "caf%C3%A9.log&name=other"} {
		if res := h.call("POST", "/sessions/"+id+"/attachments?name="+raw, guest, "x", nil); res.status != 201 {
			t.Errorf("%s: got %d %s", raw, res.status, res.raw)
		}
	}
	var got []string
	for _, m := range messagesFrom(t, h.call("GET", "/sessions/"+id+"/messages?after=1", testAdminKey, nil, nil).body) {
		got = append(got, m["name"].(string))
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// disconnectDuringPut posts an attachment whose client goes away right after the file is stored.
func disconnectDuringPut(h *appHarness, id, guest string, during func()) (fileID string, status int) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.store.onPutFile = func(putCtx context.Context, sid, fid string, data []byte) error {
		fileID = fid
		err := h.store.AzureStore.PutFile(putCtx, sid, fid, data)
		during()
		cancel()
		return err
	}
	req := httptest.NewRequest("POST", "https://relay.test/sessions/"+id+"/attachments?name=a.txt", strings.NewReader("x")).WithContext(ctx)
	req.Header.Set("Authorization", "Bearer "+guest)
	rec := httptest.NewRecorder()
	h.app.ServeHTTP(rec, req)
	return fileID, rec.Code
}

func TestAppDisconnectNeverOrphansAttachment(t *testing.T) {
	h := newHarness(t)
	id, _, guest := h.joined()
	fileID, status := disconnectDuringPut(h, id, guest, func() {})
	msgs := messagesFrom(t, h.call("GET", "/sessions/"+id+"/messages?after=1", testAdminKey, nil, nil).body)
	if status != 201 || len(msgs) != 1 || msgs[0]["attachmentId"] != fileID {
		t.Fatalf("status %d, messages %v", status, msgs)
	}

	fileID, status = disconnectDuringPut(h, id, guest, func() {
		h.call("POST", "/sessions/"+id+"/close", testAdminKey, nil, nil)
	})
	if status != 410 {
		t.Fatalf("got %d, want 410", status)
	}
	if _, ok, err := h.store.GetFile(context.Background(), id, fileID); ok || err != nil {
		t.Fatalf("file left behind: ok=%v err=%v", ok, err)
	}
}

func TestAppMasksOneAttachmentAtATime(t *testing.T) {
	h := newHarness(t)
	h.app.masking <- struct{}{} // Another upload is being masked.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := h.app.maskFile(ctx, []byte("x")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("did not wait its turn: %v", err)
	}
	<-h.app.masking
	for range 2 {
		if out, err := h.app.maskFile(context.Background(), []byte("x")); err != nil || string(out) != "x" {
			t.Fatalf("got %q, %v", out, err)
		}
	}
}
