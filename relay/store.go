package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/data/aztables"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
)

// Party identifies one side of a conversation.
type Party string

const (
	PartyDeveloper Party = "developer"
	PartyGuest     Party = "guest"
	PartySystem    Party = "system"
)

// Session is the stored metadata for a relay session.
type Session struct {
	ID            string
	Title         string
	Status        string // "open" or "closed"
	CreatedAt     string
	ExpiresAt     string
	JoinHash      string // empty when there is no outstanding join code
	JoinExpiresAt string
	GuestHash     string // empty until a guest has joined
	LastSeq       int
	Attachments   int
}

// Message is one entry in a session's log.
type Message struct {
	Seq          int    `json:"seq"`
	At           string `json:"at"`
	From         Party  `json:"from"`
	Kind         string `json:"kind"` // "text", "attachment", or "event"
	Text         string `json:"text"`
	AttachmentID string `json:"attachmentId,omitempty"`
	Name         string `json:"name,omitempty"`
	Size         int    `json:"size,omitempty"`
}

// Versioned pairs a session snapshot with its storage ETag for optimistic concurrency.
type Versioned struct {
	Session Session
	ETag    string
}

// ErrConflict indicates another writer changed the session first; re-read and retry.
var ErrConflict = errors.New("storage conflict")

// Store defines the persistence operations used by the relay.
type Store interface {
	Create(ctx context.Context, session Session) error
	Get(ctx context.Context, id string) (*Versioned, error)
	Commit(ctx context.Context, session Session, etag string, message Message) error
	Messages(ctx context.Context, id string, after int) ([]Message, error)
	List(ctx context.Context) ([]Session, error)
	PutFile(ctx context.Context, id, fileID string, data []byte) error
	GetFile(ctx context.Context, id, fileID string) ([]byte, bool, error)
	DeleteFile(ctx context.Context, id, fileID string) error
	Delete(ctx context.Context, id string) error
}

const (
	tableName     = "relay"
	containerName = "attachments"
	metaRowKey    = "meta"

	// Azurite's well-known public development storage connection string.
	devStorageConnectionString = "DefaultEndpointsProtocol=http;" +
		"AccountName=devstoreaccount1;" +
		"AccountKey=Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==;" +
		"BlobEndpoint=http://127.0.0.1:10000/devstoreaccount1;" +
		"TableEndpoint=http://127.0.0.1:10002/devstoreaccount1;"
)

func messageKey(seq int) string {
	return fmt.Sprintf("m%08d", seq)
}

var reBatchHTTPStatus = regexp.MustCompile(`HTTP/1\.[01] (\d{3}) `)

func statusCodeOf(err error) int {
	var respErr *azcore.ResponseError
	if errors.As(err, &respErr) {
		if respErr.StatusCode == http.StatusAccepted {
			// Table batch transactions return 202 on the outer response; the inner HTTP status is in the body.
			if m := reBatchHTTPStatus.FindStringSubmatch(respErr.Error()); m != nil {
				if code, convErr := strconv.Atoi(m[1]); convErr == nil {
					return code
				}
			}
		}
		return respErr.StatusCode
	}
	return 0
}

func escapeOData(s string) string {
	return strings.ReplaceAll(s, "'", "''")
}

// AzureStore persists sessions and messages in Azure Table Storage and attachments in Blob Storage.
// One table partition per session: a "meta" row plus one row per message, so a message and the
// session counters commit in one atomic transaction.
type AzureStore struct {
	table *aztables.Client
	blobs *azblob.Client

	initMu sync.Mutex
	ready  bool

	// Optional hook used by tests to observe message listing inside Delete.
	afterListMessages func(ctx context.Context, id string)
}

// NewAzureStoreFromEnv constructs an AzureStore from environment variables.
func NewAzureStoreFromEnv(getenv func(string) string) (*AzureStore, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if connStr := getenv("STORAGE_CONNECTION_STRING"); connStr != "" {
		if strings.EqualFold(strings.TrimSpace(connStr), "UseDevelopmentStorage=true") {
			connStr = devStorageConnectionString
		}
		svc, err := aztables.NewServiceClientFromConnectionString(connStr, nil)
		if err != nil {
			return nil, fmt.Errorf("creating table client: %w", err)
		}
		blobs, err := azblob.NewClientFromConnectionString(connStr, nil)
		if err != nil {
			return nil, fmt.Errorf("creating blob client: %w", err)
		}
		return &AzureStore{table: svc.NewClient(tableName), blobs: blobs}, nil
	}

	account := getenv("STORAGE_ACCOUNT_NAME")
	if account == "" {
		return nil, errors.New("Set STORAGE_ACCOUNT_NAME or STORAGE_CONNECTION_STRING")
	}
	cred, err := azidentity.NewDefaultAzureCredential(nil)
	if err != nil {
		return nil, fmt.Errorf("creating Azure credential: %w", err)
	}
	svc, err := aztables.NewServiceClient(fmt.Sprintf("https://%s.table.core.windows.net", account), cred, nil)
	if err != nil {
		return nil, fmt.Errorf("creating table client: %w", err)
	}
	blobs, err := azblob.NewClient(fmt.Sprintf("https://%s.blob.core.windows.net", account), cred, nil)
	if err != nil {
		return nil, fmt.Errorf("creating blob client: %w", err)
	}
	return &AzureStore{table: svc.NewClient(tableName), blobs: blobs}, nil
}

// ensureReady creates the table and container on first use.
func (s *AzureStore) ensureReady(ctx context.Context) error {
	s.initMu.Lock()
	defer s.initMu.Unlock()
	if s.ready {
		return nil
	}
	if _, err := s.table.CreateTable(ctx, nil); err != nil && statusCodeOf(err) != http.StatusConflict {
		return err
	}
	if _, err := s.blobs.CreateContainer(ctx, containerName, nil); err != nil && statusCodeOf(err) != http.StatusConflict {
		return err
	}
	s.ready = true
	return nil
}

type sessionEntity struct {
	PartitionKey  string `json:"PartitionKey"`
	RowKey        string `json:"RowKey"`
	Title         string `json:"title"`
	Status        string `json:"status"`
	CreatedAt     string `json:"createdAt"`
	ExpiresAt     string `json:"expiresAt"`
	JoinHash      string `json:"joinHash"`
	JoinExpiresAt string `json:"joinExpiresAt"`
	GuestHash     string `json:"guestHash"`
	LastSeq       int    `json:"lastSeq"`
	Attachments   int    `json:"attachments"`
}

type messageEntity struct {
	PartitionKey string `json:"PartitionKey"`
	RowKey       string `json:"RowKey"`
	Seq          int    `json:"seq"`
	At           string `json:"at"`
	From         Party  `json:"from"`
	Kind         string `json:"kind"`
	Text         string `json:"text"`
	AttachmentID string `json:"attachmentId,omitempty"`
	Name         string `json:"name,omitempty"`
	Size         int    `json:"size,omitempty"`
}

type keyEntity struct {
	PartitionKey string `json:"PartitionKey"`
	RowKey       string `json:"RowKey"`
}

func marshalSessionEntity(sess Session) ([]byte, error) {
	return json.Marshal(sessionEntity{
		PartitionKey:  sess.ID,
		RowKey:        metaRowKey,
		Title:         sess.Title,
		Status:        sess.Status,
		CreatedAt:     sess.CreatedAt,
		ExpiresAt:     sess.ExpiresAt,
		JoinHash:      sess.JoinHash,
		JoinExpiresAt: sess.JoinExpiresAt,
		GuestHash:     sess.GuestHash,
		LastSeq:       sess.LastSeq,
		Attachments:   sess.Attachments,
	})
}

func unmarshalSessionEntity(raw []byte) (Session, error) {
	var e sessionEntity
	if err := json.Unmarshal(raw, &e); err != nil {
		return Session{}, err
	}
	return Session{
		ID:            e.PartitionKey,
		Title:         e.Title,
		Status:        e.Status,
		CreatedAt:     e.CreatedAt,
		ExpiresAt:     e.ExpiresAt,
		JoinHash:      e.JoinHash,
		JoinExpiresAt: e.JoinExpiresAt,
		GuestHash:     e.GuestHash,
		LastSeq:       e.LastSeq,
		Attachments:   e.Attachments,
	}, nil
}

func (s *AzureStore) Create(ctx context.Context, session Session) error {
	if err := s.ensureReady(ctx); err != nil {
		return err
	}
	raw, err := marshalSessionEntity(session)
	if err != nil {
		return err
	}
	_, err = s.table.AddEntity(ctx, raw, nil)
	return err
}

func (s *AzureStore) Get(ctx context.Context, id string) (*Versioned, error) {
	if err := s.ensureReady(ctx); err != nil {
		return nil, err
	}
	resp, err := s.table.GetEntity(ctx, id, metaRowKey, nil)
	if err != nil {
		if statusCodeOf(err) == http.StatusNotFound {
			return nil, nil
		}
		return nil, err
	}
	sess, err := unmarshalSessionEntity(resp.Value)
	if err != nil {
		return nil, err
	}
	return &Versioned{Session: sess, ETag: string(resp.ETag)}, nil
}

// Commit atomically writes the session and its new message, if the session is still at etag.
func (s *AzureStore) Commit(ctx context.Context, session Session, etag string, message Message) error {
	metaRaw, err := marshalSessionEntity(session)
	if err != nil {
		return err
	}
	msgEnt := messageEntity{
		PartitionKey: session.ID,
		RowKey:       messageKey(message.Seq),
		Seq:          message.Seq,
		At:           message.At,
		From:         message.From,
		Kind:         message.Kind,
		Text:         message.Text,
	}
	if message.AttachmentID != "" {
		msgEnt.AttachmentID = message.AttachmentID
		msgEnt.Name = message.Name
		msgEnt.Size = message.Size
	}
	msgRaw, err := json.Marshal(msgEnt)
	if err != nil {
		return err
	}
	ifMatch := azcore.ETag(etag)
	_, err = s.table.SubmitTransaction(ctx, []aztables.TransactionAction{
		{ActionType: aztables.TransactionTypeUpdateReplace, Entity: metaRaw, IfMatch: &ifMatch},
		{ActionType: aztables.TransactionTypeAdd, Entity: msgRaw},
	}, nil)
	if err != nil {
		switch statusCodeOf(err) {
		case http.StatusNotFound, http.StatusConflict, http.StatusPreconditionFailed:
			return ErrConflict
		}
		return err
	}
	return nil
}

func (s *AzureStore) Messages(ctx context.Context, id string, after int) ([]Message, error) {
	// The upper bound stops short of the "meta" row.
	filter := fmt.Sprintf("PartitionKey eq '%s' and RowKey gt '%s' and RowKey lt 'ma'", escapeOData(id), messageKey(after))
	pager := s.table.NewListEntitiesPager(&aztables.ListEntitiesOptions{Filter: &filter})
	out := []Message{}
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, raw := range page.Entities {
			var e messageEntity
			if err := json.Unmarshal(raw, &e); err != nil {
				return nil, err
			}
			msg := Message{
				Seq:  e.Seq,
				At:   e.At,
				From: e.From,
				Kind: e.Kind,
				Text: e.Text,
			}
			if e.AttachmentID != "" {
				msg.AttachmentID = e.AttachmentID
				msg.Name = e.Name
				msg.Size = e.Size
			}
			out = append(out, msg)
		}
	}
	return out, nil
}

func (s *AzureStore) List(ctx context.Context) ([]Session, error) {
	if err := s.ensureReady(ctx); err != nil {
		return nil, err
	}
	filter := fmt.Sprintf("RowKey eq '%s'", metaRowKey)
	pager := s.table.NewListEntitiesPager(&aztables.ListEntitiesOptions{Filter: &filter})
	out := []Session{}
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, raw := range page.Entities {
			sess, err := unmarshalSessionEntity(raw)
			if err != nil {
				return nil, err
			}
			out = append(out, sess)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt > out[j].CreatedAt
	})
	return out, nil
}

func (s *AzureStore) PutFile(ctx context.Context, id, fileID string, data []byte) error {
	_, err := s.blobs.UploadBuffer(ctx, containerName, id+"/"+fileID, data, nil)
	return err
}

func (s *AzureStore) GetFile(ctx context.Context, id, fileID string) ([]byte, bool, error) {
	resp, err := s.blobs.DownloadStream(ctx, containerName, id+"/"+fileID, nil)
	if err != nil {
		if statusCodeOf(err) == http.StatusNotFound {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

func (s *AzureStore) DeleteFile(ctx context.Context, id, fileID string) error {
	_, err := s.blobs.DeleteBlob(ctx, containerName, id+"/"+fileID, nil)
	if err != nil && statusCodeOf(err) != http.StatusNotFound {
		return err
	}
	return nil
}

// Delete closes the session first, so that nothing can be added behind the delete and outlive it.
// The meta row goes last, so an interrupted delete is still listed and can be retried.
// Safe to run twice at once.
func (s *AzureStore) Delete(ctx context.Context, id string) error {
	if err := s.seal(ctx, id); err != nil {
		return err
	}
	prefix := id + "/"
	pager := s.blobs.NewListBlobsFlatPager(containerName, &azblob.ListBlobsFlatOptions{Prefix: &prefix})
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return err
		}
		for _, item := range page.Segment.BlobItems {
			if item.Name == nil {
				continue
			}
			if _, err := s.blobs.DeleteBlob(ctx, containerName, *item.Name, nil); err != nil && statusCodeOf(err) != http.StatusNotFound {
				return err
			}
		}
	}
	msgs, err := s.Messages(ctx, id, 0)
	if err != nil {
		return err
	}
	if s.afterListMessages != nil {
		s.afterListMessages(ctx, id)
	}
	for i := 0; i < len(msgs); i += 100 {
		end := i + 100
		if end > len(msgs) {
			end = len(msgs)
		}
		batch := msgs[i:end]
		actions := make([]aztables.TransactionAction, len(batch))
		anyETag := azcore.ETagAny
		for j, m := range batch {
			raw, err := json.Marshal(keyEntity{PartitionKey: id, RowKey: messageKey(m.Seq)})
			if err != nil {
				return err
			}
			actions[j] = aztables.TransactionAction{
				ActionType: aztables.TransactionTypeDelete,
				Entity:     raw,
				IfMatch:    &anyETag,
			}
		}
		if _, err := s.table.SubmitTransaction(ctx, actions, nil); err != nil {
			if statusCodeOf(err) != http.StatusNotFound {
				return err
			}
			// Another delete got to some of these first, which fails the whole batch.
			for _, m := range batch {
				if err := s.deleteRow(ctx, id, messageKey(m.Seq)); err != nil {
					return err
				}
			}
		}
	}
	return s.deleteRow(ctx, id, metaRowKey)
}

// seal closes the session and revokes all guest access, retrying on conflict.
func (s *AzureStore) seal(ctx context.Context, id string) error {
	for {
		found, err := s.Get(ctx, id)
		if err != nil {
			return err
		}
		if found == nil {
			return nil
		}
		sess := found.Session
		if sess.Status == "closed" && sess.GuestHash == "" && sess.JoinHash == "" {
			return nil
		}
		sess.Status = "closed"
		sess.GuestHash = ""
		sess.JoinHash = ""
		raw, err := marshalSessionEntity(sess)
		if err != nil {
			return err
		}
		etag := azcore.ETag(found.ETag)
		_, err = s.table.UpdateEntity(ctx, raw, &aztables.UpdateEntityOptions{
			IfMatch:    &etag,
			UpdateMode: aztables.UpdateModeReplace,
		})
		if err == nil {
			return nil
		}
		switch statusCodeOf(err) {
		case http.StatusNotFound, http.StatusPreconditionFailed:
			// Someone else changed or removed the session: look again.
			continue
		default:
			return err
		}
	}
}

func (s *AzureStore) deleteRow(ctx context.Context, id, rowKey string) error {
	anyETag := azcore.ETagAny
	_, err := s.table.DeleteEntity(ctx, id, rowKey, &aztables.DeleteEntityOptions{IfMatch: &anyETag})
	if err != nil && statusCodeOf(err) != http.StatusNotFound {
		return err
	}
	return nil
}
