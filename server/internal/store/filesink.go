package store

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/andyredo/ai-edr/server/internal/model"
)

// FileSink writes rotating NDJSON files (dev / small deployments) and can
// search them with a bounded scan.
type FileSink struct {
	dir      string
	maxBytes int64
	maxFiles int

	mu   sync.Mutex
	f    *os.File
	w    *bufio.Writer
	size int64
}

const maxScanBytes = 1 << 30 // bound per search

func NewFileSink(dir string, maxFileMB, maxFiles int) (*FileSink, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if maxFileMB <= 0 {
		maxFileMB = 128
	}
	if maxFiles <= 0 {
		maxFiles = 64
	}
	return &FileSink{dir: dir, maxBytes: int64(maxFileMB) << 20, maxFiles: maxFiles}, nil
}

func (s *FileSink) rotateLocked() error {
	if s.f != nil {
		s.w.Flush()
		s.f.Close()
		s.f = nil
	}
	name := filepath.Join(s.dir, fmt.Sprintf("events-%s.ndjson", time.Now().UTC().Format("20060102T150405.000000000")))
	f, err := os.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	s.f, s.w, s.size = f, bufio.NewWriterSize(f, 256<<10), 0
	return s.pruneLocked()
}

func (s *FileSink) filesLocked() []string {
	m, _ := filepath.Glob(filepath.Join(s.dir, "events-*.ndjson"))
	sort.Strings(m)
	return m
}

func (s *FileSink) pruneLocked() error {
	files := s.filesLocked()
	for len(files) > s.maxFiles {
		if err := os.Remove(files[0]); err != nil {
			return err
		}
		files = files[1:]
	}
	return nil
}

func (s *FileSink) Write(_ context.Context, evs []*model.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range evs {
		if s.f == nil || s.size >= s.maxBytes {
			if err := s.rotateLocked(); err != nil {
				return err
			}
		}
		n, err := s.w.Write(e.Raw)
		if err != nil {
			return err
		}
		if err := s.w.WriteByte('\n'); err != nil {
			return err
		}
		s.size += int64(n) + 1
	}
	if s.w != nil {
		return s.w.Flush()
	}
	return nil
}

func (s *FileSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil {
		return nil
	}
	s.w.Flush()
	err := s.f.Close()
	s.f = nil
	return err
}

type hit struct {
	t   time.Time
	raw json.RawMessage
}

func (s *FileSink) Search(ctx context.Context, q Query) ([]json.RawMessage, error) {
	s.mu.Lock()
	if s.w != nil {
		s.w.Flush()
	}
	files := s.filesLocked()
	s.mu.Unlock()
	var hits []hit
	var scanned int64
	for i := len(files) - 1; i >= 0; i-- {
		st, err := os.Stat(files[i])
		if err != nil {
			continue
		}
		if st.ModTime().Before(q.From) {
			break // older files cannot contain newer events
		}
		scanned += st.Size()
		if scanned > maxScanBytes {
			break
		}
		if err := s.scanFile(ctx, files[i], q, &hits); err != nil {
			return nil, err
		}
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].t.After(hits[j].t) })
	if len(hits) > q.Limit {
		hits = hits[:q.Limit]
	}
	out := make([]json.RawMessage, len(hits))
	for i, h := range hits {
		out[i] = h.raw
	}
	return out, nil
}

func (s *FileSink) scanFile(ctx context.Context, path string, q Query, hits *[]hit) error {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), model.MaxLineBytes+1024)
	n := 0
	for sc.Scan() {
		if n++; n%4096 == 0 && ctx.Err() != nil {
			return ctx.Err()
		}
		line := sc.Bytes()
		if q.Text != "" && !strings.Contains(strings.ToLower(string(line)), strings.ToLower(q.Text)) {
			continue
		}
		var m map[string]any
		if json.Unmarshal(line, &m) != nil {
			continue
		}
		ts, _ := m["time"].(string)
		t, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil || t.Before(q.From) || t.After(q.To) {
			continue
		}
		if !q.matchEvent(m, nil) {
			continue
		}
		*hits = append(*hits, hit{t, append(json.RawMessage(nil), line...)})
		// keep memory bounded: trim to 4x limit periodically
		if len(*hits) > q.Limit*4+1000 {
			sort.Slice(*hits, func(i, j int) bool { return (*hits)[i].t.After((*hits)[j].t) })
			*hits = (*hits)[:q.Limit]
		}
	}
	return sc.Err()
}

// NullSink discards telemetry (sink.type: none).
type NullSink struct{}

func (NullSink) Write(context.Context, []*model.Event) error { return nil }
func (NullSink) Close() error                                { return nil }
func (NullSink) Search(context.Context, Query) ([]json.RawMessage, error) {
	return nil, nil
}
