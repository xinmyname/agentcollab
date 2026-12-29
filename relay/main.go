package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"runtime/debug"
	"strings"

	"agentcollab/instructions"
)

// responseBuffer captures a handler's response so that the unread request body can be drained
// before replying. The Azure Functions host proxy reports a 500 if the reply arrives while it
// is still sending the body. FUNCTIONS_REQUEST_BODY_SIZE_LIMIT bounds how much there can be.
type responseBuffer struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func newResponseBuffer() *responseBuffer {
	return &responseBuffer{header: make(http.Header), status: http.StatusOK}
}

func (b *responseBuffer) Header() http.Header         { return b.header }
func (b *responseBuffer) WriteHeader(statusCode int)  { b.status = statusCode }
func (b *responseBuffer) Write(p []byte) (int, error) { return b.body.Write(p) }

func (b *responseBuffer) flushTo(w http.ResponseWriter) {
	for k, vals := range b.header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(b.status)
	_, _ = w.Write(b.body.Bytes())
}

type customHandlerResponse struct {
	Outputs     map[string]any `json:"Outputs,omitempty"`
	Logs        []string       `json:"Logs,omitempty"`
	ReturnValue any            `json:"ReturnValue,omitempty"`
}

// memoryLimit makes Go collect garbage sooner as the heap nears it. The smallest instance has only about
// 100 MB to spare beside the Functions host. It is a soft limit, and GOMEMLIMIT overrides it.
const memoryLimit = 64 << 20

func main() {
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(memoryLimit)
	}
	store, err := NewAzureStoreFromEnv(os.Getenv)
	if err != nil {
		log.Fatalf("store setup failed: %v", err)
	}

	// Set by Azure to the app's real hostname, and by Core Tools to localhost:<port>.
	// The request's own URL is no substitute: with forwarding it is the custom handler's local address.
	baseURL := ""
	if hostname := os.Getenv("WEBSITE_HOSTNAME"); hostname != "" {
		scheme := "https"
		if strings.HasPrefix(hostname, "localhost") || strings.HasPrefix(hostname, "127.0.0.1") {
			scheme = "http"
		}
		baseURL = scheme + "://" + hostname
	}

	relay := NewApp(AppOptions{
		Store:             store,
		AdminKeyHash:      os.Getenv("ADMIN_KEY_SHA256"),
		BaseURL:           baseURL,
		GuestInstructions: instructions.Guest,
	})

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/purge" {
			handlePurge(w, r, relay)
			return
		}
		buf := newResponseBuffer()
		relay.ServeHTTP(buf, r)
		if r.Body != nil {
			_, _ = io.Copy(io.Discard, r.Body)
		}
		buf.flushTo(w)
	})

	port := os.Getenv("FUNCTIONS_CUSTOMHANDLER_PORT")
	if port == "" {
		port = "8080"
	}
	log.Printf("AgentCollab relay listening on 127.0.0.1:%s", port)
	if err := http.ListenAndServe("127.0.0.1:"+port, handler); err != nil {
		log.Fatal(err)
	}
}

func handlePurge(w http.ResponseWriter, r *http.Request, relay *App) {
	if r.Body != nil {
		_, _ = io.Copy(io.Discard, r.Body)
	}
	res, err := relay.Purge(r.Context())
	if err != nil {
		log.Printf("Purge failed: %v", err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	logs := []string{fmt.Sprintf("Purged %d expired sessions", res.Purged)}
	if len(res.Failed) > 0 {
		msg := fmt.Sprintf("Could not purge %d sessions, will retry tomorrow: %s", len(res.Failed), strings.Join(res.Failed, ", "))
		logs = append(logs, msg)
		log.Println(msg)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(customHandlerResponse{Logs: logs})
}
