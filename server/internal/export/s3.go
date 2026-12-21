package export

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/andyredo/ai-edr/server/internal/config"
	"github.com/andyredo/ai-edr/server/internal/model"
	"github.com/andyredo/ai-edr/server/internal/util"
)

type s3Sender struct {
	c      config.Exporter
	client *http.Client
	now    func() time.Time
}

func newS3(c config.Exporter) (Sender, error) {
	if c.Bucket == "" || c.AccessKey == "" || c.SecretKey == "" {
		return nil, errors.New("s3 needs bucket, access_key, secret_key")
	}
	if c.Region == "" {
		c.Region = "us-east-1"
	}
	if c.Endpoint != "" {
		if err := requireHTTPS(c.Endpoint, true); err != nil {
			return nil, err
		}
	}
	cl, err := newHTTPClient(c)
	return &s3Sender{c, cl, time.Now}, err
}

func (s *s3Sender) objectURL(key string) (u *url.URL, host string) {
	esc := uriEncodePath(key)
	if s.c.Endpoint != "" {
		base, _ := url.Parse(strings.TrimRight(s.c.Endpoint, "/"))
		// custom endpoints (MinIO, R2, Ceph, ...) always use path style
		u = &url.URL{Scheme: base.Scheme, Host: base.Host, Opaque: "//" + base.Host + "/" + s.c.Bucket + "/" + esc}
		return u, base.Host
	}
	if s.c.PathStyle {
		host = "s3." + s.c.Region + ".amazonaws.com"
		return &url.URL{Scheme: "https", Host: host, Opaque: "//" + host + "/" + s.c.Bucket + "/" + esc}, host
	}
	host = s.c.Bucket + ".s3." + s.c.Region + ".amazonaws.com"
	return &url.URL{Scheme: "https", Host: host, Opaque: "//" + host + "/" + esc}, host
}

func (s *s3Sender) Send(ctx context.Context, batch []*model.Event) error {
	var raw bytes.Buffer
	gz := gzip.NewWriter(&raw)
	for _, e := range batch {
		gz.Write(payload(e, s.c.Format))
		gz.Write([]byte{'\n'})
	}
	if err := gz.Close(); err != nil {
		return &PermanentError{err}
	}
	now := s.now().UTC()
	prefix := strings.Trim(s.c.Prefix, "/")
	if prefix != "" {
		prefix += "/"
	}
	key := fmt.Sprintf("%sdt=%s/hour=%s/%s.ndjson.gz", prefix, now.Format("2006-01-02"), now.Format("15"), util.NewUUIDv7())
	u, host := s.objectURL(key)
	body := raw.Bytes()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPut, u.String(), bytes.NewReader(body))
	req.Host = host
	ph := sha256Hex(body)
	req.Header.Set("Content-Type", "application/x-ndjson")
	req.Header.Set("Content-Encoding", "gzip")
	hdrs := map[string]string{"host": host, "x-amz-content-sha256": ph, "x-amz-date": now.Format("20060102T150405Z"),
		"content-type": "application/x-ndjson", "content-encoding": "gzip"}
	if s.c.SessionToken != "" {
		hdrs["x-amz-security-token"] = s.c.SessionToken
		req.Header.Set("X-Amz-Security-Token", s.c.SessionToken)
	}
	req.Header.Set("X-Amz-Content-Sha256", ph)
	req.Header.Set("X-Amz-Date", hdrs["x-amz-date"])
	req.Header.Set("Authorization", SigV4Authorization("PUT", "/"+pathOf(u, s.c.Bucket, host, s.c.Endpoint != "" || s.c.PathStyle, key), "", hdrs, ph,
		s.c.AccessKey, s.c.SecretKey, s.c.Region, "s3", now))
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	return classify(resp)
}

func pathOf(_ *url.URL, bucket, _ string, pathStyle bool, key string) string {
	if pathStyle {
		return bucket + "/" + uriEncodePath(key)
	}
	return uriEncodePath(key)
}

func (s *s3Sender) Close() error { return nil }

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

// uriEncodePath percent-encodes each path segment per SigV4 (keeps '/').
func uriEncodePath(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = uriEncode(s)
	}
	return strings.Join(segs, "/")
}

func uriEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// SigV4Authorization computes the AWS Signature Version 4 Authorization
// header value. canonicalURI must already be URI-encoded; headers is the
// set of headers to sign (lower-case names).
func SigV4Authorization(method, canonicalURI, canonicalQuery string, headers map[string]string, payloadHash,
	accessKey, secretKey, region, service string, t time.Time) string {
	names := make([]string, 0, len(headers))
	for k := range headers {
		names = append(names, k)
	}
	sort.Strings(names)
	var ch strings.Builder
	for _, n := range names {
		ch.WriteString(n + ":" + strings.TrimSpace(headers[n]) + "\n")
	}
	signed := strings.Join(names, ";")
	canonical := strings.Join([]string{method, canonicalURI, canonicalQuery, ch.String(), signed, payloadHash}, "\n")
	date := t.UTC().Format("20060102")
	scope := date + "/" + region + "/" + service + "/aws4_request"
	sts := "AWS4-HMAC-SHA256\n" + t.UTC().Format("20060102T150405Z") + "\n" + scope + "\n" + sha256Hex([]byte(canonical))
	k := hmacSHA256([]byte("AWS4"+secretKey), date)
	k = hmacSHA256(k, region)
	k = hmacSHA256(k, service)
	k = hmacSHA256(k, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(k, sts))
	return "AWS4-HMAC-SHA256 Credential=" + accessKey + "/" + scope + ", SignedHeaders=" + signed + ", Signature=" + sig
}
