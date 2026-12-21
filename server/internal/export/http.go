package export

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/andyredo/ai-edr/server/internal/config"
	"github.com/andyredo/ai-edr/server/internal/model"
)

func tlsConfig(c config.TLSClient) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: c.InsecureSkipVerify}
	if c.CAFile != "" {
		pem, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("ca_file has no certificates")
		}
		cfg.RootCAs = pool
	}
	return cfg, nil
}

func newHTTPClient(c config.Exporter) (*http.Client, error) {
	tc, err := tlsConfig(c.TLS)
	if err != nil {
		return nil, err
	}
	to := c.Timeout
	if to <= 0 {
		to = 30 * time.Second
	}
	return &http.Client{Timeout: to, Transport: &http.Transport{TLSClientConfig: tc, MaxIdleConns: 4, IdleConnTimeout: 60 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second, ForceAttemptHTTP2: true}}, nil
}

// classify converts an HTTP response into nil / retryable / permanent error.
func classify(resp *http.Response) error {
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	err := fmt.Errorf("http %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	switch {
	case resp.StatusCode == 408 || resp.StatusCode == 425 || resp.StatusCode == 429 || resp.StatusCode >= 500:
		return err
	default:
		return &PermanentError{err}
	}
}

func buildSender(c config.Exporter) (Sender, error) {
	switch c.Type {
	case "splunk_hec":
		return newSplunk(c)
	case "webhook":
		return newWebhook(c)
	case "elasticsearch":
		return newElastic(c)
	case "sentinel":
		return newSentinel(c)
	case "ocsf":
		return newOCSF(c)
	case "syslog":
		return newSyslog(c)
	case "kafka":
		return newKafka(c)
	case "s3":
		return newS3(c)
	}
	return nil, fmt.Errorf("unknown exporter type %q", c.Type)
}

func requireHTTPS(raw string, allowPlain bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid url %q", raw)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return fmt.Errorf("url scheme must be http or https")
	}
	return nil
}

// ---------- Splunk HEC ----------

type splunk struct {
	c      config.Exporter
	client *http.Client
}

func newSplunk(c config.Exporter) (Sender, error) {
	if c.URL == "" || c.Token == "" {
		return nil, errors.New("splunk_hec needs url and token")
	}
	if err := requireHTTPS(c.URL, true); err != nil {
		return nil, err
	}
	cl, err := newHTTPClient(c)
	return &splunk{c, cl}, err
}

func (s *splunk) Send(ctx context.Context, batch []*model.Event) error {
	var buf bytes.Buffer
	src := s.c.Source
	if src == "" {
		src = "ai-edr"
	}
	for _, e := range batch {
		rec := map[string]any{"time": float64(e.ParsedTime.UnixNano()) / 1e9, "host": e.Hostname, "source": src,
			"sourcetype": "edr:" + e.Class, "event": payload(e, s.c.Format)}
		if s.c.Index != "" {
			rec["index"] = s.c.Index
		}
		b, _ := json.Marshal(rec)
		buf.Write(b)
		buf.WriteByte('\n')
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, s.c.URL, &buf)
	req.Header.Set("Authorization", "Splunk "+s.c.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	return classify(resp)
}
func (s *splunk) Close() error { return nil }

// ---------- generic webhook ----------

// Sign computes the webhook signature: hex(HMAC-SHA256(secret, ts + "." + body)).
func Sign(secret, ts string, body []byte) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(ts))
	m.Write([]byte{'.'})
	m.Write(body)
	return hex.EncodeToString(m.Sum(nil))
}

type webhook struct {
	c      config.Exporter
	client *http.Client
}

func newWebhook(c config.Exporter) (Sender, error) {
	if c.URL == "" {
		return nil, errors.New("webhook needs url")
	}
	if c.Secret == "" {
		return nil, errors.New("webhook needs a secret for HMAC signing")
	}
	if err := requireHTTPS(c.URL, true); err != nil {
		return nil, err
	}
	cl, err := newHTTPClient(c)
	return &webhook{c, cl}, err
}

func (w *webhook) Send(ctx context.Context, batch []*model.Event) error {
	parts := make([]json.RawMessage, len(batch))
	for i, e := range batch {
		parts[i] = payload(e, w.c.Format)
	}
	body, _ := json.Marshal(map[string]any{"events": parts})
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, w.c.URL, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-EDR-Timestamp", ts)
	req.Header.Set("X-EDR-Signature", "sha256="+Sign(w.c.Secret, ts, body))
	for k, v := range w.c.Headers {
		req.Header.Set(k, v)
	}
	resp, err := w.client.Do(req)
	if err != nil {
		return err
	}
	return classify(resp)
}
func (w *webhook) Close() error { return nil }

// ---------- OCSF passthrough ----------

type ocsfHTTP struct {
	c      config.Exporter
	client *http.Client
}

func newOCSF(c config.Exporter) (Sender, error) {
	if c.URL == "" {
		return nil, errors.New("ocsf exporter needs url")
	}
	if err := requireHTTPS(c.URL, true); err != nil {
		return nil, err
	}
	cl, err := newHTTPClient(c)
	return &ocsfHTTP{c, cl}, err
}

func (o *ocsfHTTP) Send(ctx context.Context, batch []*model.Event) error {
	var buf bytes.Buffer
	for _, e := range batch {
		buf.Write(payload(e, "ocsf"))
		buf.WriteByte('\n')
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, o.c.URL, &buf)
	req.Header.Set("Content-Type", "application/x-ndjson")
	if o.c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+o.c.Token)
	}
	for k, v := range o.c.Headers {
		req.Header.Set(k, v)
	}
	resp, err := o.client.Do(req)
	if err != nil {
		return err
	}
	return classify(resp)
}
func (o *ocsfHTTP) Close() error { return nil }

// ---------- Elasticsearch / OpenSearch _bulk ----------

type elastic struct {
	c      config.Exporter
	client *http.Client
	url    string
}

func newElastic(c config.Exporter) (Sender, error) {
	if c.URL == "" {
		return nil, errors.New("elasticsearch needs url")
	}
	if err := requireHTTPS(c.URL, true); err != nil {
		return nil, err
	}
	if c.Index == "" {
		c.Index = "edr-events"
	}
	cl, err := newHTTPClient(c)
	return &elastic{c, cl, strings.TrimRight(c.URL, "/") + "/_bulk"}, err
}

func (e *elastic) Send(ctx context.Context, batch []*model.Event) error {
	var buf bytes.Buffer
	for _, ev := range batch {
		meta, _ := json.Marshal(map[string]any{"index": map[string]any{"_index": e.c.Index, "_id": ev.ID}})
		buf.Write(meta)
		buf.WriteByte('\n')
		buf.Write(withTimestamp(payload(ev, e.c.Format), ev.ParsedTime.UTC().Format(time.RFC3339Nano)))
		buf.WriteByte('\n')
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, e.url, &buf)
	req.Header.Set("Content-Type", "application/x-ndjson")
	switch {
	case e.c.APIKey != "":
		req.Header.Set("Authorization", "ApiKey "+e.c.APIKey)
	case e.c.Username != "":
		req.SetBasicAuth(e.c.Username, e.c.Password)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return err
	}
	if resp.StatusCode != 200 {
		return classify(resp)
	}
	defer resp.Body.Close()
	var br struct {
		Errors bool `json:"errors"`
		Items  []map[string]struct {
			Status int `json:"status"`
		} `json:"items"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&br); err != nil {
		return fmt.Errorf("decode bulk response: %w", err)
	}
	if !br.Errors {
		return nil
	}
	pe := &PartialError{Err: errors.New("bulk item failures")}
	for i, item := range br.Items {
		if i >= len(batch) {
			break
		}
		for _, r := range item {
			switch {
			case r.Status < 300:
			case r.Status == 429 || r.Status >= 500:
				pe.Retry = append(pe.Retry, batch[i])
			default:
				pe.Dead = append(pe.Dead, batch[i])
			}
		}
	}
	return pe
}
func (e *elastic) Close() error { return nil }

// ---------- Microsoft Sentinel (Logs Ingestion API) ----------

type sentinel struct {
	c      config.Exporter
	client *http.Client

	mu      sync.Mutex
	token   string
	expires time.Time
}

const sentinelMaxBody = 900 << 10 // API limit is 1 MB per call

func newSentinel(c config.Exporter) (Sender, error) {
	if c.TenantID == "" || c.ClientID == "" || c.ClientSecret == "" || c.DCEURL == "" || c.DCRID == "" || c.Stream == "" {
		return nil, errors.New("sentinel needs tenant_id, client_id, client_secret, dce_url, dcr_immutable_id, stream")
	}
	if c.TokenURL == "" {
		c.TokenURL = "https://login.microsoftonline.com/" + url.PathEscape(c.TenantID) + "/oauth2/v2.0/token"
	}
	cl, err := newHTTPClient(c)
	return &sentinel{c: c, client: cl}, err
}

func (s *sentinel) getToken(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.token != "" && time.Now().Before(s.expires.Add(-time.Minute)) {
		return s.token, nil
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {s.c.ClientID},
		"client_secret": {s.c.ClientSecret}, "scope": {"https://monitor.azure.com/.default"}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, s.c.TokenURL, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := s.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		// 4xx here is almost always bad credentials; keep retryable (secrets may be rotated) but do not echo secrets.
		return "", fmt.Errorf("oauth token request failed: http %d %s", resp.StatusCode, sanitizeErr(string(body)))
	}
	var tr struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&tr); err != nil || tr.AccessToken == "" {
		return "", errors.New("oauth token response invalid")
	}
	s.token, s.expires = tr.AccessToken, time.Now().Add(time.Duration(tr.ExpiresIn)*time.Second)
	return s.token, nil
}

func sanitizeErr(s string) string {
	if len(s) > 200 {
		s = s[:200]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 {
			return ' '
		}
		return r
	}, s)
}

func (s *sentinel) record(e *model.Event) json.RawMessage {
	b, _ := json.Marshal(map[string]any{
		"TimeGenerated": e.ParsedTime.UTC().Format(time.RFC3339Nano), "EventId": e.ID, "AgentId": e.AgentID, "Computer": e.Hostname,
		"OS": e.OS, "Class": e.Class, "Activity": e.Activity, "Severity": e.Severity, "RawEvent": json.RawMessage(e.Raw)})
	return b
}

func (s *sentinel) Send(ctx context.Context, batch []*model.Event) error {
	endpoint := strings.TrimRight(s.c.DCEURL, "/") + "/dataCollectionRules/" + url.PathEscape(s.c.DCRID) +
		"/streams/" + url.PathEscape(s.c.Stream) + "?api-version=2023-01-01"
	i := 0
	for i < len(batch) {
		var chunk []json.RawMessage
		size, j := 2, i
		for j < len(batch) {
			r := s.record(batch[j])
			if len(chunk) > 0 && size+len(r)+1 > sentinelMaxBody {
				break
			}
			chunk = append(chunk, r)
			size += len(r) + 1
			j++
		}
		if err := s.post(ctx, endpoint, chunk); err != nil {
			if i == 0 {
				return err
			}
			var perm *PermanentError
			if errors.As(err, &perm) {
				return &PartialError{Dead: batch[i:], Err: err}
			}
			return &PartialError{Retry: batch[i:], Err: err}
		}
		i = j
	}
	return nil
}

func (s *sentinel) post(ctx context.Context, endpoint string, chunk []json.RawMessage) error {
	tok, err := s.getToken(ctx)
	if err != nil {
		return err
	}
	body, _ := json.Marshal(chunk)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	if resp.StatusCode == 401 {
		s.mu.Lock()
		s.token = ""
		s.mu.Unlock()
	}
	return classify(resp)
}
func (s *sentinel) Close() error { return nil }

var _ = base64.StdEncoding
