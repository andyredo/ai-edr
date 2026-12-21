package api

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"
)

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// readJSON decodes a size-limited JSON body; unknown fields are rejected
// when strict is true (console API).
func readJSON(w http.ResponseWriter, r *http.Request, max int64, strict bool, v any) bool {
	body, closeFn, err := decodedBody(w, r, max, max*8)
	if err != nil {
		writeBodyErr(w, err)
		return false
	}
	defer closeFn()
	dec := json.NewDecoder(body)
	if strict {
		dec.DisallowUnknownFields()
	}
	if err := dec.Decode(v); err != nil {
		var mb *http.MaxBytesError
		if errors.As(err, &mb) || errors.Is(err, errTooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "request body too large")
			return false
		}
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return false
	}
	return true
}

var errTooLarge = errors.New("decompressed body too large")
var errEncoding = errors.New("unsupported content-encoding")

func writeBodyErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errEncoding):
		writeErr(w, http.StatusUnsupportedMediaType, "unsupported content-encoding (use zstd, gzip or identity)")
	default:
		writeErr(w, http.StatusBadRequest, "invalid request body")
	}
}

// limitedReader fails with errTooLarge once more than n bytes were read.
type limitedReader struct {
	r io.Reader
	n int64
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.n < 0 {
		return 0, errTooLarge
	}
	if int64(len(p)) > l.n+1 {
		p = p[:l.n+1]
	}
	n, err := l.r.Read(p)
	l.n -= int64(n)
	if l.n < 0 {
		return n, errTooLarge
	}
	return n, err
}

// decodedBody applies the compressed size limit, then decompresses
// (zstd | gzip | identity) with a decompressed size limit.
func decodedBody(w http.ResponseWriter, r *http.Request, maxBody, maxDecoded int64) (io.Reader, func(), error) {
	body := http.MaxBytesReader(w, r.Body, maxBody)
	enc := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding")))
	switch enc {
	case "", "identity":
		return &limitedReader{body, maxDecoded}, func() {}, nil
	case "gzip", "x-gzip":
		gz, err := gzip.NewReader(body)
		if err != nil {
			return nil, nil, err
		}
		return &limitedReader{gz, maxDecoded}, func() { gz.Close() }, nil
	case "zstd":
		zd, err := zstd.NewReader(body, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(32<<20), zstd.WithDecoderMaxMemory(uint64(maxDecoded)))
		if err != nil {
			return nil, nil, err
		}
		return &limitedReader{zd, maxDecoded}, zd.Close, nil
	}
	return nil, nil, errEncoding
}

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

// ---------- token bucket rate limiter ----------

type bucket struct {
	tokens float64
	last   time.Time
}

type rateLimiter struct {
	mu    sync.Mutex
	m     map[string]*bucket
	rate  float64
	burst float64
	max   int
	now   func() time.Time
}

func newRateLimiter(rps float64, burst int) *rateLimiter {
	return &rateLimiter{m: map[string]*bucket{}, rate: rps, burst: float64(burst), max: 100000, now: time.Now}
}

func (l *rateLimiter) allow(key string) bool {
	if l.rate <= 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b, ok := l.m[key]
	if !ok {
		if len(l.m) >= l.max {
			for k, v := range l.m {
				if now.Sub(v.last) > 10*time.Minute {
					delete(l.m, k)
				}
			}
			if len(l.m) >= l.max {
				return false
			}
		}
		b = &bucket{tokens: l.burst, last: now}
		l.m[key] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * l.rate
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
