package export

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/andyredo/ai-edr/server/internal/config"
	"github.com/andyredo/ai-edr/server/internal/model"
)

// syslogSender speaks RFC 5424 over TCP or TLS with a persistent connection.
type syslogSender struct {
	c      config.Exporter
	tlsCfg *tls.Config
	octet  bool

	mu   sync.Mutex
	conn net.Conn
}

func newSyslog(c config.Exporter) (Sender, error) {
	if c.Address == "" {
		return nil, errors.New("syslog needs address host:port")
	}
	if c.Network == "" {
		c.Network = "tcp"
	}
	if c.Network != "tcp" && c.Network != "tls" {
		return nil, errors.New("syslog network must be tcp or tls")
	}
	s := &syslogSender{c: c}
	if c.Network == "tls" {
		tc, err := tlsConfig(c.TLS)
		if err != nil {
			return nil, err
		}
		host, _, err := net.SplitHostPort(c.Address)
		if err != nil {
			return nil, err
		}
		tc.ServerName = host
		s.tlsCfg = tc
	}
	switch c.Framing {
	case "octet":
		s.octet = true
	case "newline":
	case "":
		s.octet = c.Network == "tls" // RFC 5425 default
	default:
		return nil, errors.New("syslog framing must be newline or octet")
	}
	return s, nil
}

func (s *syslogSender) dial(ctx context.Context) (net.Conn, error) {
	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	if s.tlsCfg != nil {
		return (&tls.Dialer{NetDialer: d, Config: s.tlsCfg}).DialContext(ctx, "tcp", s.c.Address)
	}
	return d.DialContext(ctx, "tcp", s.c.Address)
}

func (s *syslogSender) Send(ctx context.Context, batch []*model.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		c, err := s.dial(ctx)
		if err != nil {
			return err
		}
		s.conn = c
	}
	var sb strings.Builder
	for _, e := range batch {
		line := SyslogLine(e, s.c.Format, s.c.Facility)
		if s.octet {
			fmt.Fprintf(&sb, "%d %s", len(line), line)
		} else {
			sb.WriteString(line)
			sb.WriteByte('\n')
		}
	}
	dl, ok := ctx.Deadline()
	if !ok {
		dl = time.Now().Add(30 * time.Second)
	}
	_ = s.conn.SetWriteDeadline(dl)
	if _, err := s.conn.Write([]byte(sb.String())); err != nil {
		s.conn.Close()
		s.conn = nil
		return err
	}
	return nil
}

func (s *syslogSender) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn != nil {
		err := s.conn.Close()
		s.conn = nil
		return err
	}
	return nil
}
