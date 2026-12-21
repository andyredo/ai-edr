package store

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/andyredo/ai-edr/server/internal/model"
)

// CHSink batches events into ClickHouse (see deploy/clickhouse/schema.sql).
type CHSink struct {
	conn    driver.Conn
	table   string
	queue   chan *model.Event
	batch   int
	flush   time.Duration
	dlqPath string
	log     *slog.Logger
	wg      sync.WaitGroup
	closing chan struct{}
	once    sync.Once
}

var tableRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?$`)

type CHConfig struct {
	DSN           string
	Table         string
	BatchSize     int
	FlushInterval time.Duration
	QueueSize     int
	DLQPath       string
}

func NewCHSink(c CHConfig, log *slog.Logger) (*CHSink, error) {
	if !tableRe.MatchString(c.Table) {
		return nil, fmt.Errorf("invalid clickhouse table name %q", c.Table)
	}
	opts, err := clickhouse.ParseDSN(c.DSN)
	if err != nil {
		return nil, fmt.Errorf("clickhouse dsn: %w", err)
	}
	opts.Compression = &clickhouse.Compression{Method: clickhouse.CompressionLZ4}
	conn, err := clickhouse.Open(opts)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := conn.Ping(ctx); err != nil {
		log.Warn("clickhouse ping failed; will keep retrying on write", "err", err)
	}
	if c.BatchSize <= 0 {
		c.BatchSize = 5000
	}
	if c.FlushInterval <= 0 {
		c.FlushInterval = 2 * time.Second
	}
	if c.QueueSize <= 0 {
		c.QueueSize = 200000
	}
	s := &CHSink{conn: conn, table: c.Table, queue: make(chan *model.Event, c.QueueSize), batch: c.BatchSize,
		flush: c.FlushInterval, dlqPath: c.DLQPath, log: log, closing: make(chan struct{})}
	s.wg.Add(1)
	go s.loop()
	return s, nil
}

// Write enqueues; it never blocks. A full queue yields ErrBackpressure.
func (s *CHSink) Write(ctx context.Context, evs []*model.Event) error {
	if cap(s.queue)-len(s.queue) < len(evs) {
		return ErrBackpressure
	}
	for _, e := range evs {
		select {
		case s.queue <- e:
		default:
			return ErrBackpressure
		}
	}
	return nil
}

func (s *CHSink) Close() error {
	s.once.Do(func() { close(s.closing) })
	s.wg.Wait()
	return s.conn.Close()
}

func (s *CHSink) loop() {
	defer s.wg.Done()
	t := time.NewTicker(s.flush)
	defer t.Stop()
	buf := make([]*model.Event, 0, s.batch)
	flush := func() {
		if len(buf) == 0 {
			return
		}
		s.insertWithRetry(buf)
		buf = buf[:0]
	}
	for {
		select {
		case e := <-s.queue:
			buf = append(buf, e)
			if len(buf) >= s.batch {
				flush()
			}
		case <-t.C:
			flush()
		case <-s.closing:
			for {
				select {
				case e := <-s.queue:
					buf = append(buf, e)
					if len(buf) >= s.batch {
						flush()
					}
				default:
					flush()
					return
				}
			}
		}
	}
}

func (s *CHSink) insertWithRetry(evs []*model.Event) {
	delay := 500 * time.Millisecond
	var err error
	for attempt := 0; attempt < 6; attempt++ {
		if err = s.insert(evs); err == nil {
			return
		}
		s.log.Warn("clickhouse insert failed", "attempt", attempt+1, "err", err)
		select {
		case <-time.After(delay):
		case <-s.closing:
			attempt = 6
		}
		if delay < 30*time.Second {
			delay *= 2
		}
	}
	s.deadLetter(evs)
}

func (s *CHSink) deadLetter(evs []*model.Event) {
	if s.dlqPath == "" {
		s.log.Error("dropping events after clickhouse failure", "count", len(evs))
		return
	}
	f, err := os.OpenFile(s.dlqPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		s.log.Error("cannot open clickhouse dead-letter file", "err", err)
		return
	}
	defer f.Close()
	for _, e := range evs {
		f.Write(e.Raw)
		f.Write([]byte{'\n'})
	}
	s.log.Error("events written to dead-letter file", "count", len(evs), "path", s.dlqPath)
}

const chInsertCols = `time, id, agent_id, hostname, os, class, activity, severity,
 process_uid, process_parent_uid, process_pid, process_name, process_path, process_cmd_line, process_user, process_sha256,
 file_path, file_sha256, net_dst_ip, net_dst_port, net_hostname, dns_query, registry_key, browser_domain, rule_id, raw`

func (s *CHSink) insert(evs []*model.Event) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	b, err := s.conn.PrepareBatch(ctx, "INSERT INTO "+s.table+" ("+chInsertCols+")")
	if err != nil {
		return err
	}
	for _, e := range evs {
		var p model.Process
		if e.Process != nil {
			p = *e.Process
		}
		var fp, fh, dip, dh, dq, rk, bd, rid string
		var dport uint16
		if e.File != nil {
			fp, fh = e.File.Path, e.File.SHA256
		}
		if e.Network != nil {
			dip, dh, dport = e.Network.DstIP, e.Network.Hostname, uint16(e.Network.DstPort)
		}
		if e.DNS != nil {
			dq = e.DNS.Query
		}
		if e.Registry != nil {
			rk = e.Registry.Key
		}
		if e.Browser != nil {
			bd = e.Browser.Domain
		}
		if e.Finding != nil {
			rid = e.Finding.RuleID
		}
		if err := b.Append(e.ParsedTime, e.ID, e.AgentID, e.Hostname, e.OS, e.Class, e.Activity, uint8(e.Severity),
			p.UID, p.ParentUID, uint32(p.PID), p.Name, p.Path, p.CmdLine, p.User, p.SHA256,
			fp, fh, dip, dport, dh, dq, rk, bd, rid, string(e.Raw)); err != nil {
			return err
		}
	}
	return b.Send()
}

// Search builds a parameterised query. Column names come only from the
// SearchFields whitelist; every value is bound as a parameter.
func (s *CHSink) Search(ctx context.Context, q Query) ([]json.RawMessage, error) {
	sqlText, args := buildCHQuery(s.table, q)
	rows, err := s.conn.Query(ctx, sqlText, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []json.RawMessage
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		out = append(out, json.RawMessage(raw))
	}
	return out, rows.Err()
}

func likeEscape(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

func buildCHQuery(table string, q Query) (string, []any) {
	var where []string
	var args []any
	where = append(where, "time >= ?", "time <= ?")
	args = append(args, q.From.UTC(), q.To.UTC())
	if q.Text != "" {
		where = append(where, "positionCaseInsensitiveUTF8(raw, ?) > 0")
		args = append(args, q.Text)
	}
	for _, f := range q.Filters {
		spec := SearchFields[f.Field]
		col := spec.Column
		switch f.Op {
		case "eq":
			if spec.Numeric {
				n, _ := strconv.ParseInt(f.Value, 10, 64)
				where = append(where, col+" = ?")
				args = append(args, n)
			} else {
				where = append(where, "lower("+col+") = lower(?)")
				args = append(args, f.Value)
			}
		case "ne":
			if spec.Numeric {
				n, _ := strconv.ParseInt(f.Value, 10, 64)
				where = append(where, col+" != ?")
				args = append(args, n)
			} else {
				where = append(where, "lower("+col+") != lower(?)")
				args = append(args, f.Value)
			}
		case "contains":
			where = append(where, "positionCaseInsensitiveUTF8("+col+", ?) > 0")
			args = append(args, f.Value)
		case "startswith":
			where = append(where, "lower("+col+") LIKE lower(?)")
			args = append(args, likeEscape(f.Value)+"%")
		case "endswith":
			where = append(where, "lower("+col+") LIKE lower(?)")
			args = append(args, "%"+likeEscape(f.Value))
		case "in":
			ph := make([]string, len(f.Values))
			for i, v := range f.Values {
				ph[i] = "lower(?)"
				if spec.Numeric {
					ph[i] = "?"
					n, _ := strconv.ParseInt(v, 10, 64)
					args = append(args, n)
				} else {
					args = append(args, v)
				}
			}
			if spec.Numeric {
				where = append(where, col+" IN ("+strings.Join(ph, ",")+")")
			} else {
				where = append(where, "lower("+col+") IN ("+strings.Join(ph, ",")+")")
			}
		case "gte", "lte":
			n, _ := strconv.ParseInt(f.Value, 10, 64)
			op := ">="
			if f.Op == "lte" {
				op = "<="
			}
			where = append(where, col+" "+op+" ?")
			args = append(args, n)
		}
	}
	return "SELECT raw FROM " + table + " WHERE " + strings.Join(where, " AND ") +
		" ORDER BY time DESC LIMIT " + strconv.Itoa(q.Limit), args
}
