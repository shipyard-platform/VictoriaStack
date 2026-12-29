package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxPayload           = 4 << 20
	defaultBatchMaxBytes = 4 << 20
	defaultSlotLimit     = 16
	maxSlotLimit         = 64
	defaultSlotWait      = 5 * time.Second
)

type basicUser struct {
	Username string
	Password string
}

type bufferedItem struct {
	entry   batchEntry
	payload []byte
}

type signalBuffer struct {
	items []bufferedItem
	bytes int
	timer *time.Timer
}

type batchCoalescer struct {
	mu          sync.Mutex
	maxBytes    int
	interval    time.Duration
	buffers     map[string]*signalBuffer
	flushBundle func(signal string, items []bufferedItem) error
	closed      bool
}

func newBatchCoalescer(maxBytes int, interval time.Duration, flushFn func(signal string, items []bufferedItem) error) *batchCoalescer {
	if maxBytes < 1 {
		maxBytes = defaultBatchMaxBytes
	}
	return &batchCoalescer{
		maxBytes:    maxBytes,
		interval:    interval,
		buffers:     make(map[string]*signalBuffer),
		flushBundle: flushFn,
	}
}

func (c *batchCoalescer) append(signal string, entry batchEntry, payload []byte) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return errors.New("archive coalescer closed")
	}
	buf := c.buffers[signal]
	if buf == nil {
		buf = &signalBuffer{}
		c.buffers[signal] = buf
	}
	buf.items = append(buf.items, bufferedItem{entry: entry, payload: payload})
	buf.bytes += len(payload)

	var toFlush []bufferedItem
	if buf.bytes >= c.maxBytes {
		if buf.timer != nil {
			buf.timer.Stop()
			buf.timer = nil
		}
		toFlush = buf.items
		buf.items = nil
		buf.bytes = 0
	} else if buf.timer == nil {
		sig := signal
		buf.timer = time.AfterFunc(c.interval, func() {
			if err := c.flushSignal(sig); err != nil {
				log.Printf("archive scheduled flush failed (%s): %v", sig, err)
			}
		})
	}
	c.mu.Unlock()

	if len(toFlush) > 0 {
		return c.flushBundle(signal, toFlush)
	}
	return nil
}

func (c *batchCoalescer) flushSignal(signal string) error {
	c.mu.Lock()
	buf := c.buffers[signal]
	if buf == nil || len(buf.items) == 0 {
		if buf != nil && buf.timer != nil {
			buf.timer.Stop()
			buf.timer = nil
		}
		c.mu.Unlock()
		return nil
	}
	if buf.timer != nil {
		buf.timer.Stop()
		buf.timer = nil
	}
	toFlush := buf.items
	buf.items = nil
	buf.bytes = 0
	c.mu.Unlock()

	return c.flushBundle(signal, toFlush)
}

func (c *batchCoalescer) Close() error {
	c.mu.Lock()
	c.closed = true
	pending := make(map[string][]bufferedItem, len(c.buffers))
	for sig, buf := range c.buffers {
		if buf.timer != nil {
			buf.timer.Stop()
			buf.timer = nil
		}
		if len(buf.items) > 0 {
			pending[sig] = buf.items
			buf.items = nil
			buf.bytes = 0
		}
	}
	c.mu.Unlock()

	var errs []error
	for sig, items := range pending {
		if err := c.flushBundle(sig, items); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", sig, err))
		}
	}
	return errors.Join(errs...)
}

type gateway struct {
	root        *os.Root
	slots       chan struct{}
	signalSlots map[string]chan struct{}
	slotTimeout time.Duration
	dirs        sync.Map
	users       []basicUser
	coalescer   *batchCoalescer
}

// newGateway constructs an archive gateway with per-signal concurrency slots so
// high-volume metrics traffic cannot starve logs or traces under FUSE latency.
func newGateway(root *os.Root, perSignalConcurrency int) *gateway {
	return newGatewayWithAuth(root, perSignalConcurrency, nil)
}

func newGatewayWithAuth(root *os.Root, perSignalConcurrency int, users []basicUser) *gateway {
	return newGatewayWithBatching(root, perSignalConcurrency, users, defaultBatchMaxBytes, 0)
}

func newGatewayWithBatching(root *os.Root, perSignalConcurrency int, users []basicUser, batchMaxBytes int, batchFlushInterval time.Duration) *gateway {
	limit := perSignalConcurrency
	if limit < 1 {
		limit = defaultSlotLimit
	}
	if limit > maxSlotLimit {
		limit = maxSlotLimit
	}
	g := &gateway{
		root: root,
		signalSlots: map[string]chan struct{}{
			"metrics": make(chan struct{}, limit),
			"logs":    make(chan struct{}, limit),
			"traces":  make(chan struct{}, limit),
		},
		slotTimeout: defaultSlotWait,
		users:       users,
	}
	if batchFlushInterval > 0 {
		g.coalescer = newBatchCoalescer(batchMaxBytes, batchFlushInterval, g.writeBundle)
	}
	return g
}

func (g *gateway) Close() error {
	if g.coalescer == nil {
		return nil
	}
	return g.coalescer.Close()
}

func unquoteYAMLValue(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		if u, err := strconv.Unquote(s); err == nil {
			return u
		}
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
	}
	return s
}

// loadAuthUsers parses vmauth-compatible users YAML or username:password lines.
func loadAuthUsers(configPath string) ([]basicUser, error) {
	f, err := os.Open(configPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var users []basicUser
	var cur basicUser
	hasCur := false
	flush := func() {
		if hasCur {
			users = append(users, cur)
			cur = basicUser{}
			hasCur = false
		}
	}

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		trimmed := strings.TrimSpace(scanner.Text())
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "- ") {
			item := strings.TrimSpace(strings.TrimPrefix(trimmed, "- "))
			if k, v, ok := strings.Cut(item, ":"); ok {
				key := strings.TrimSpace(k)
				val := unquoteYAMLValue(v)
				switch key {
				case "username":
					flush()
					cur.Username = val
					hasCur = true
				case "password":
					if hasCur && cur.Password != "" {
						flush()
					}
					cur.Password = val
					hasCur = true
				}
			}
			continue
		}
		if k, v, ok := strings.Cut(trimmed, ":"); ok {
			key := strings.TrimSpace(k)
			val := unquoteYAMLValue(v)
			switch key {
			case "users":
				continue
			case "username":
				if hasCur && cur.Username != "" {
					flush()
				}
				cur.Username = val
				hasCur = true
			case "password":
				cur.Password = val
				hasCur = true
			case "url_map", "src_paths", "drop_src_path_prefix_parts", "url_prefix", "url_map_default", "retry_status_codes", "headers":
				continue
			default:
				if !strings.HasPrefix(trimmed, "url_") && !strings.Contains(trimmed, " ") && val != "" && key != "" && !hasCur {
					// Support plain username:password lines outside YAML sections.
					users = append(users, basicUser{Username: key, Password: val})
				}
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	flush()

	if len(users) == 0 {
		return nil, errors.New("no valid users found in auth config")
	}
	for i, u := range users {
		if u.Username == "" || u.Password == "" {
			return nil, fmt.Errorf("auth user entry %d missing username or password", i)
		}
	}
	return users, nil
}

func (g *gateway) authorized(r *http.Request) bool {
	return checkBasicAuth(g.users, r)
}

func checkBasicAuth(users []basicUser, r *http.Request) bool {
	if len(users) == 0 {
		return true
	}
	u, p, ok := r.BasicAuth()
	if !ok {
		return false
	}
	matched := false
	for _, candidate := range users {
		uOK := subtle.ConstantTimeCompare([]byte(u), []byte(candidate.Username)) == 1
		pOK := subtle.ConstantTimeCompare([]byte(p), []byte(candidate.Password)) == 1
		if uOK && pOK {
			matched = true
		}
	}
	return matched
}

func (g *gateway) acquireSlot(ctx context.Context, signal string) (func(), bool) {
	ch := g.slots
	if g.signalSlots != nil {
		if sc, ok := g.signalSlots[signal]; ok {
			ch = sc
		}
	}
	if ch == nil {
		return func() {}, true
	}
	wait := g.slotTimeout
	if wait <= 0 {
		select {
		case ch <- struct{}{}:
			return func() { <-ch }, true
		default:
			return nil, false
		}
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case ch <- struct{}{}:
		return func() { <-ch }, true
	case <-ctx.Done():
		return nil, false
	case <-timer.C:
		return nil, false
	}
}

type batchEntry struct {
	ReceivedAt time.Time   `json:"received_at"`
	Path       string      `json:"path"`
	Headers    http.Header `json:"headers"`
	Size       int         `json:"size"`
	SHA256     string      `json:"sha256"`
}

type archiveHeader struct {
	Version    int          `json:"version"`
	Signal     string       `json:"signal,omitempty"`
	ReceivedAt time.Time    `json:"received_at"`
	Path       string       `json:"path"`
	Headers    http.Header  `json:"headers,omitempty"`
	Size       int          `json:"size"`
	SHA256     string       `json:"sha256"`
	Count      int          `json:"count,omitempty"`
	Entries    []batchEntry `json:"entries,omitempty"`
}

func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !g.authorized(r) {
		w.Header().Set("WWW-Authenticate", `Basic realm="obs-ingest"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	var signal string
	archivePath := r.URL.Path
	switch r.URL.EscapedPath() {
	case "/api/v1/write", "/v1/metrics", "/insert/opentelemetry/v1/metrics":
		signal = "metrics"
	case "/ingest/otlp/v1/metrics":
		signal = "metrics"
		archivePath = "/v1/metrics"
	case "/ingest/metrics/api/v1/write":
		signal = "metrics"
		archivePath = "/api/v1/write"
	case "/insert/jsonline", "/v1/logs", "/insert/opentelemetry/v1/logs":
		signal = "logs"
	case "/ingest/otlp/v1/logs":
		signal = "logs"
		archivePath = "/v1/logs"
	case "/v1/traces", "/insert/opentelemetry/v1/traces":
		signal = "traces"
	case "/ingest/otlp/v1/traces":
		signal = "traces"
		archivePath = "/v1/traces"
	default:
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "query parameters are unsupported", http.StatusBadRequest)
		return
	}

	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	encoding := strings.ToLower(r.Header.Get("Content-Encoding"))
	otlp := signal == "traces" || strings.HasSuffix(archivePath, "/v1/logs") || strings.HasSuffix(archivePath, "/v1/metrics")
	version := r.Header.Get("X-Prometheus-Remote-Write-Version")
	switch {
	case err != nil,
		otlp && media != "application/x-protobuf" && media != "application/json",
		otlp && encoding != "" && encoding != "gzip",
		!otlp && signal == "metrics" && (media != "application/x-protobuf" || encoding != "snappy" || (version != "" && version != "0.1.0")),
		!otlp && signal == "logs" && media != "application/x-ndjson" && media != "application/json" && media != "application/stream+json",
		!otlp && signal == "logs" && encoding != "" && encoding != "gzip":
		http.Error(w, "unsupported telemetry format", http.StatusUnsupportedMediaType)
		return
	}

	release, acquired := g.acquireSlot(r.Context(), signal)
	if !acquired {
		http.Error(w, "archive busy", http.StatusServiceUnavailable)
		return
	}
	defer release()

	payload, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPayload))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "batch exceeds 4 MiB", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "could not read batch", http.StatusBadRequest)
		return
	}
	if len(payload) == 0 {
		http.Error(w, "empty batch", http.StatusBadRequest)
		return
	}
	headers := make(http.Header)
	for _, name := range []string{
		"Content-Type", "Content-Encoding", "X-Prometheus-Remote-Write-Version",
		"VL-Stream-Fields", "VL-Time-Field", "VL-Msg-Field", "AccountID", "ProjectID",
	} {
		if values := r.Header.Values(name); len(values) > 0 {
			headers[name] = values
		}
	}
	checksum := sha256.Sum256(payload)
	now := time.Now().UTC()
	shaHex := hex.EncodeToString(checksum[:])
	var writeErr error
	if g.coalescer != nil {
		entry := batchEntry{
			ReceivedAt: now,
			Path:       archivePath,
			Headers:    headers,
			Size:       len(payload),
			SHA256:     shaHex,
		}
		writeErr = g.coalescer.append(signal, entry, payload)
	} else {
		header := archiveHeader{
			Version: 1, ReceivedAt: now, Path: archivePath,
			Headers: headers, Size: len(payload), SHA256: shaHex,
		}
		writeErr = g.write(signal, header, payload)
	}
	if writeErr != nil {
		log.Printf("archive write failed (%s): %v", signal, writeErr)
		http.Error(w, "archive unavailable", http.StatusServiceUnavailable)
		return
	}

	if otlp {
		w.Header().Set("Content-Type", media)
		if media == "application/json" {
			_, _ = io.WriteString(w, "{}")
		} else {
			w.WriteHeader(http.StatusOK)
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (g *gateway) ensureDir(dir string) error {
	if _, ok := g.dirs.Load(dir); ok {
		return nil
	}
	if err := g.root.MkdirAll(dir, 0700); err != nil {
		return err
	}
	g.dirs.Store(dir, struct{}{})
	return nil
}

func (g *gateway) writeBundle(signal string, items []bufferedItem) error {
	if len(items) == 0 {
		return nil
	}
	entries := make([]batchEntry, len(items))
	totalSize := 0
	for i, item := range items {
		entries[i] = item.entry
		totalSize += len(item.payload)
	}
	var combined bytes.Buffer
	combined.Grow(totalSize)
	h := sha256.New()
	for _, item := range items {
		combined.Write(item.payload)
		h.Write(item.payload)
	}
	header := archiveHeader{
		Version:    2,
		Signal:     signal,
		ReceivedAt: time.Now().UTC(),
		Path:       entries[0].Path,
		Size:       totalSize,
		SHA256:     hex.EncodeToString(h.Sum(nil)),
		Count:      len(entries),
		Entries:    entries,
	}
	return g.writeAtomic(signal, header, combined.Bytes())
}

func (g *gateway) writeAtomic(signal string, header archiveHeader, payload []byte) error {
	dir := path.Join(signal, header.ReceivedAt.Format("2006/01/02/15"))
	if err := g.ensureDir(dir); err != nil {
		return err
	}
	base := header.ReceivedAt.Format("150405.000000000") + "-" + rand.Text()
	tmpName := path.Join(dir, "."+base+".batch.tmp")
	finalName := path.Join(dir, base+".batch")

	var prefix bytes.Buffer
	if err := json.NewEncoder(&prefix).Encode(header); err != nil {
		return err
	}
	file, err := g.root.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrNotExist) {
		g.dirs.Delete(dir)
		if mkErr := g.ensureDir(dir); mkErr != nil {
			return mkErr
		}
		file, err = g.root.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	}
	if err != nil {
		return err
	}
	_, writeErr := io.Copy(file, io.MultiReader(&prefix, bytes.NewReader(payload)))
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		_ = g.root.Remove(tmpName)
		return err
	}
	if err := g.root.Rename(tmpName, finalName); err != nil {
		_ = g.root.Remove(tmpName)
		return err
	}
	return nil
}

func (g *gateway) write(signal string, header archiveHeader, payload []byte) error {
	dir := path.Join(signal, header.ReceivedAt.Format("2006/01/02/15"))
	if err := g.ensureDir(dir); err != nil {
		return err
	}
	// A new object per batch avoids S3FS append and rename operations.
	name := path.Join(dir, header.ReceivedAt.Format("150405.000000000")+"-"+rand.Text()+".batch")
	var prefix bytes.Buffer
	if err := json.NewEncoder(&prefix).Encode(header); err != nil {
		return err
	}
	file, err := g.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrNotExist) {
		// Reconcile stale dir cache if the target hour directory was removed externally.
		g.dirs.Delete(dir)
		if mkErr := g.ensureDir(dir); mkErr != nil {
			return mkErr
		}
		file, err = g.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	}
	if err != nil {
		return err
	}
	_, writeErr := io.Copy(file, io.MultiReader(&prefix, bytes.NewReader(payload)))
	closeErr := file.Close()
	// Failed batches may leave artifacts. Readers verify size and checksum
	// before replay, and writers never delete or overwrite an object.
	return errors.Join(writeErr, closeErr)
}
