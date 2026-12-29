package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"time"
)

const (
	defaultListLimit = 100
	maxListLimit     = 1000
	settleAge        = 1 * time.Second
)

type readGateway struct {
	root     *os.Root
	users    []basicUser
	listSlot chan struct{}
}

type batchItem struct {
	Key        string      `json:"key"`
	Signal     string      `json:"signal"`
	ReceivedAt time.Time   `json:"received_at"`
	Path       string      `json:"path"`
	Size       int         `json:"size"`
	SHA256     string      `json:"sha256"`
	Headers    http.Header `json:"headers,omitempty"`
}

type listBatchesResponse struct {
	Batches    []batchItem `json:"batches"`
	NextCursor string      `json:"next_cursor,omitempty"`
	HasMore    bool        `json:"has_more"`
}

// Every descendant begins with dir + "/". A directory that sorts entirely
// before the exclusive cursor cannot contain any result for this page.
func directoryBeforeCursor(dir, after string) bool {
	prefix := dir + "/"
	return after != "" && prefix < after && !strings.HasPrefix(after, prefix)
}

func newReadGateway(root *os.Root, users []basicUser) *readGateway {
	return &readGateway{root: root, users: users, listSlot: make(chan struct{}, 1)}
}

func (g *readGateway) authorized(r *http.Request) bool {
	return checkBasicAuth(g.users, r)
}

func (g *readGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "mode": "read-only"})
		return
	}

	if !g.authorized(r) {
		w.Header().Set("WWW-Authenticate", `Basic realm="obs-archive"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "read-only archive: GET or HEAD required", http.StatusMethodNotAllowed)
		return
	}

	switch {
	case r.URL.Path == "/":
		writeJSON(w, http.StatusOK, map[string]any{
			"service":   "obs-archive",
			"mode":      "read-only",
			"endpoints": []string{"/archive/v1/batches", "/archive/v1/batches/download", "/healthz"},
		})
	case r.URL.Path == "/archive/v1/batches" || r.URL.Path == "/v1/batches":
		g.handleList(w, r)
	case r.URL.Path == "/archive/v1/batches/download" || r.URL.Path == "/v1/batches/download":
		key := r.URL.Query().Get("key")
		g.handleDownload(w, r, key)
	case strings.HasPrefix(r.URL.Path, "/archive/v1/objects/"):
		key := strings.TrimPrefix(r.URL.Path, "/archive/v1/objects/")
		g.handleDownload(w, r, key)
	default:
		http.NotFound(w, r)
	}
}

func (g *readGateway) handleList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	sigParam := strings.TrimSpace(q.Get("signal"))
	var signals []string
	switch sigParam {
	case "":
		signals = []string{"logs", "metrics", "traces"}
	case "metrics", "logs", "traces":
		signals = []string{sigParam}
	default:
		http.Error(w, "invalid signal (expected metrics, logs, or traces)", http.StatusBadRequest)
		return
	}

	limit := defaultListLimit
	if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed < 1 {
			http.Error(w, "invalid limit", http.StatusBadRequest)
			return
		}
		if parsed > maxListLimit {
			parsed = maxListLimit
		}
		limit = parsed
	}
	after := strings.TrimSpace(q.Get("after"))
	cutoff := time.Now().Add(-settleAge)

	select {
	case g.listSlot <- struct{}{}:
		defer func() { <-g.listSlot }()
	default:
		w.Header().Set("Retry-After", "1")
		http.Error(w, "archive listing busy", http.StatusServiceUnavailable)
		return
	}

	items := make([]batchItem, 0, limit)
	hasMore := false
	rootFS := g.root.FS()
	for _, sig := range signals {
		// Batch keys use fixed-width date partitions and sort in traversal order.
		err := fs.WalkDir(rootFS, sig, func(key string, entry fs.DirEntry, walkErr error) error {
			if err := r.Context().Err(); err != nil {
				return err
			}
			if walkErr != nil {
				if key == sig && errors.Is(walkErr, fs.ErrNotExist) {
					return nil
				}
				return walkErr
			}
			if entry.IsDir() {
				if directoryBeforeCursor(key, after) {
					return fs.SkipDir
				}
				return nil
			}
			if key <= after || !strings.HasSuffix(key, ".batch") {
				return nil
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			if info.ModTime().After(cutoff) {
				return nil
			}
			if len(items) == limit {
				hasMore = true
				return fs.SkipAll
			}
			hdr, err := g.readBatchHeader(key)
			if err != nil {
				return err
			}
			items = append(items, batchItem{
				Key: key, Signal: sig, ReceivedAt: hdr.ReceivedAt, Path: hdr.Path,
				Size: hdr.Size, SHA256: hdr.SHA256, Headers: hdr.Headers,
			})
			return nil
		})
		if err != nil {
			http.Error(w, "archive unavailable", http.StatusServiceUnavailable)
			return
		}
		if hasMore {
			break
		}
	}

	resp := listBatchesResponse{
		Batches: items,
		HasMore: hasMore,
	}
	if len(items) > 0 {
		resp.NextCursor = items[len(items)-1].Key
	}
	writeJSON(w, http.StatusOK, resp)
}

func validateBatchKey(raw string) (string, bool) {
	cleaned := path.Clean(strings.TrimSpace(raw))
	if cleaned == "." || cleaned == "" || strings.HasPrefix(cleaned, "/") || strings.HasPrefix(cleaned, "..") {
		return "", false
	}
	if !strings.HasSuffix(cleaned, ".batch") {
		return "", false
	}
	if !strings.HasPrefix(cleaned, "metrics/") &&
		!strings.HasPrefix(cleaned, "logs/") &&
		!strings.HasPrefix(cleaned, "traces/") {
		return "", false
	}
	return cleaned, true
}

func (g *readGateway) readBatchHeader(key string) (*archiveHeader, error) {
	f, err := g.root.Open(key)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	line, err := bufio.NewReaderSize(f, 32<<10).ReadBytes('\n')
	if err != nil {
		return nil, err
	}
	var hdr archiveHeader
	if err := json.Unmarshal(line, &hdr); err != nil {
		return nil, err
	}
	return &hdr, nil
}

func (g *readGateway) handleDownload(w http.ResponseWriter, r *http.Request, rawKey string) {
	key, ok := validateBatchKey(rawKey)
	if !ok {
		http.Error(w, "invalid batch key", http.StatusBadRequest)
		return
	}
	f, err := g.root.Open(key)
	if err != nil {
		if os.IsNotExist(err) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "archive unavailable", http.StatusServiceUnavailable)
		return
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil || info.IsDir() {
		http.NotFound(w, r)
		return
	}
	line, err := bufio.NewReaderSize(f, 32<<10).ReadBytes('\n')
	if err != nil {
		http.Error(w, "incomplete batch", http.StatusConflict)
		return
	}
	var hdr archiveHeader
	if err := json.Unmarshal(line, &hdr); err != nil {
		http.Error(w, "corrupt batch header", http.StatusConflict)
		return
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		http.Error(w, "archive read error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	w.Header().Set("X-Archive-Path", hdr.Path)
	w.Header().Set("X-Archive-Size", strconv.Itoa(hdr.Size))
	w.Header().Set("X-Archive-SHA256", hdr.SHA256)
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = io.Copy(w, f)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
