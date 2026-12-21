// Package export fans telemetry out to SIEMs and data stores. Every exporter
// gets its own bounded queue, batching, retry with backoff and a dead-letter
// file, so one slow destination never blocks ingest or other exporters.
package export

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/andyredo/ai-edr/server/internal/config"
	"github.com/andyredo/ai-edr/server/internal/model"
)

// Sender delivers one batch to a destination.
type Sender interface {
	Send(ctx context.Context, batch []*model.Event) error
	Close() error
}

// PermanentError marks a failure that must not be retried (e.g. HTTP 400).
type PermanentError struct{ Err error }

func (e *PermanentError) Error() string { return "permanent: " + e.Err.Error() }
func (e *PermanentError) Unwrap() error { return e.Err }

// PartialError reports per-event outcomes: Retry events are retried, Dead
// events go straight to the dead-letter file. Everything else was delivered.
type PartialError struct {
	Retry []*model.Event
	Dead  []*model.Event
	Err   error
}

func (e *PartialError) Error() string { return "partial failure: " + e.Err.Error() }

// Options are the queue/retry settings of one runner.
type Options struct {
	Name            string
	Classes         []string
	MinSeverity     int
	QueueSize       int
	BatchSize       int
	BatchBytes      int
	FlushInterval   time.Duration
	MaxRetries      int
	RetryBase       time.Duration
	RetryMax        time.Duration
	SendTimeout     time.Duration
	DeadLetterDir   string
	DeadLetterMaxMB int
}

func (o *Options) defaults() {
	if o.QueueSize <= 0 {
		o.QueueSize = 10000
	}
	if o.BatchSize <= 0 {
		o.BatchSize = 500
	}
	if o.BatchBytes <= 0 {
		o.BatchBytes = 4 << 20
	}
	if o.FlushInterval <= 0 {
		o.FlushInterval = 2 * time.Second
	}
	if o.MaxRetries < 0 {
		o.MaxRetries = 0
	} else if o.MaxRetries == 0 {
		o.MaxRetries = 6
	}
	if o.RetryBase <= 0 {
		o.RetryBase = time.Second
	}
	if o.RetryMax <= 0 {
		o.RetryMax = 60 * time.Second
	}
	if o.SendTimeout <= 0 {
		o.SendTimeout = 30 * time.Second
	}
	if o.DeadLetterMaxMB <= 0 {
		o.DeadLetterMaxMB = 256
	}
}

// Stats are exported counters.
type Stats struct {
	Enqueued, Sent, Dropped, DeadLettered, Retries int64
}

type Runner struct {
	opts    Options
	sender  Sender
	log     *slog.Logger
	q       chan *model.Event
	classes map[string]bool
	stop    chan struct{}
	done    chan struct{}
	once    sync.Once
	dlq     *deadLetter

	enq, sent, dropped, dead, retries atomic.Int64
}

func NewRunner(o Options, s Sender, log *slog.Logger) (*Runner, error) {
	o.defaults()
	r := &Runner{opts: o, sender: s, log: log.With("exporter", o.Name), q: make(chan *model.Event, o.QueueSize),
		stop: make(chan struct{}), done: make(chan struct{})}
	if len(o.Classes) > 0 {
		r.classes = map[string]bool{}
		for _, c := range o.Classes {
			r.classes[c] = true
		}
	}
	if o.DeadLetterDir != "" {
		d, err := newDeadLetter(filepath.Join(o.DeadLetterDir, o.Name+".dlq.ndjson"), int64(o.DeadLetterMaxMB)<<20)
		if err != nil {
			return nil, err
		}
		r.dlq = d
	}
	go r.loop()
	return r, nil
}

// Enqueue never blocks. Events failing the filter are ignored; if the queue
// is full the event goes to the dead-letter file.
func (r *Runner) Enqueue(ev *model.Event) {
	if ev.Severity < r.opts.MinSeverity || (r.classes != nil && !r.classes[ev.Class]) {
		return
	}
	select {
	case r.q <- ev:
		r.enq.Add(1)
	default:
		r.dropped.Add(1)
		r.deadLetter([]*model.Event{ev}, "queue full")
	}
}

func (r *Runner) Stats() Stats {
	return Stats{r.enq.Load(), r.sent.Load(), r.dropped.Load(), r.dead.Load(), r.retries.Load()}
}

func (r *Runner) Name() string { return r.opts.Name }

// Close drains what it can, then shuts the sender down.
func (r *Runner) Close(timeout time.Duration) {
	r.once.Do(func() { close(r.stop) })
	select {
	case <-r.done:
	case <-time.After(timeout):
		r.log.Warn("exporter drain timed out", "queued", len(r.q))
	}
	_ = r.sender.Close()
}

func (r *Runner) loop() {
	defer close(r.done)
	t := time.NewTimer(r.opts.FlushInterval)
	defer t.Stop()
	var batch []*model.Event
	var bytes int
	flush := func() {
		if len(batch) > 0 {
			r.deliver(batch)
			batch, bytes = nil, 0
		}
	}
	add := func(e *model.Event) {
		batch = append(batch, e)
		bytes += len(e.Raw)
		if len(batch) >= r.opts.BatchSize || bytes >= r.opts.BatchBytes {
			flush()
		}
	}
	for {
		select {
		case e := <-r.q:
			add(e)
		case <-t.C:
			flush()
			t.Reset(r.opts.FlushInterval)
		case <-r.stop:
			for {
				select {
				case e := <-r.q:
					add(e)
				default:
					flush()
					return
				}
			}
		}
	}
}

func (r *Runner) backoff(attempt int) time.Duration {
	d := r.opts.RetryBase << uint(attempt)
	if d <= 0 || d > r.opts.RetryMax {
		d = r.opts.RetryMax
	}
	return d/2 + time.Duration(rand.Int63n(int64(d/2)+1)) // equal jitter
}

func (r *Runner) deliver(batch []*model.Event) {
	for attempt := 0; ; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), r.opts.SendTimeout)
		err := r.sender.Send(ctx, batch)
		cancel()
		if err == nil {
			r.sent.Add(int64(len(batch)))
			return
		}
		var perm *PermanentError
		var part *PartialError
		switch {
		case errors.As(err, &perm):
			r.log.Error("permanent export failure", "err", err, "events", len(batch))
			r.deadLetter(batch, err.Error())
			return
		case errors.As(err, &part):
			r.sent.Add(int64(len(batch) - len(part.Retry) - len(part.Dead)))
			if len(part.Dead) > 0 {
				r.deadLetter(part.Dead, part.Err.Error())
			}
			batch = part.Retry
			if len(batch) == 0 {
				return
			}
		}
		if attempt >= r.opts.MaxRetries {
			r.log.Error("export retries exhausted", "err", err, "events", len(batch))
			r.deadLetter(batch, "retries exhausted: "+err.Error())
			return
		}
		r.retries.Add(1)
		r.log.Warn("export failed, will retry", "err", err, "attempt", attempt+1, "events", len(batch))
		select {
		case <-time.After(r.backoff(attempt)):
		case <-r.stop:
			// shutting down: do not hold up exit, park the batch on disk
			r.deadLetter(batch, "shutdown during retry")
			return
		}
	}
}

func (r *Runner) deadLetter(batch []*model.Event, reason string) {
	r.dead.Add(int64(len(batch)))
	if r.dlq == nil {
		r.log.Error("dropping events (no dead_letter_dir configured)", "events", len(batch), "reason", reason)
		return
	}
	if err := r.dlq.write(batch); err != nil {
		r.log.Error("dead-letter write failed", "err", err)
	}
}

// deadLetter appends raw events to an NDJSON file, rotating to <file>.1 at
// maxBytes so disk use stays bounded (2x max).
type deadLetter struct {
	mu   sync.Mutex
	path string
	max  int64
}

func newDeadLetter(path string, max int64) (*deadLetter, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	return &deadLetter{path: path, max: max}, nil
}

func (d *deadLetter) write(batch []*model.Event) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if st, err := os.Stat(d.path); err == nil && st.Size() >= d.max {
		_ = os.Rename(d.path, d.path+".1")
	}
	f, err := os.OpenFile(d.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	for _, e := range batch {
		if _, err := f.Write(append(append([]byte(nil), e.Raw...), '\n')); err != nil {
			return err
		}
	}
	return nil
}

// Manager owns all runners.
type Manager struct {
	runners []*Runner
}

// New builds exporters from config.
func New(cfgs []config.Exporter, deadLetterDir string, log *slog.Logger) (*Manager, error) {
	m := &Manager{}
	for _, c := range cfgs {
		s, err := buildSender(c)
		if err != nil {
			m.Close(time.Second)
			return nil, fmt.Errorf("exporter %q: %w", c.Name, err)
		}
		dir := c.DeadLetterDir
		if dir == "" {
			dir = deadLetterDir
		}
		r, err := NewRunner(Options{
			Name: c.Name, Classes: c.Filter.Classes, MinSeverity: c.Filter.MinSeverity, QueueSize: c.QueueSize,
			BatchSize: c.BatchSize, BatchBytes: c.BatchBytes, FlushInterval: c.FlushInterval, MaxRetries: c.MaxRetries,
			RetryBase: c.RetryBase, RetryMax: c.RetryMax, SendTimeout: c.Timeout, DeadLetterDir: dir, DeadLetterMaxMB: c.DeadLetterMaxMB,
		}, s, log)
		if err != nil {
			m.Close(time.Second)
			return nil, fmt.Errorf("exporter %q: %w", c.Name, err)
		}
		m.runners = append(m.runners, r)
	}
	return m, nil
}

// Publish offers an event to every exporter.
func (m *Manager) Publish(ev *model.Event) {
	if m == nil {
		return
	}
	for _, r := range m.runners {
		r.Enqueue(ev)
	}
}

func (m *Manager) Stats() map[string]Stats {
	out := map[string]Stats{}
	for _, r := range m.runners {
		out[r.Name()] = r.Stats()
	}
	return out
}

func (m *Manager) Close(timeout time.Duration) {
	var wg sync.WaitGroup
	for _, r := range m.runners {
		wg.Add(1)
		go func() { defer wg.Done(); r.Close(timeout) }()
	}
	wg.Wait()
}
