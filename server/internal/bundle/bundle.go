package bundle

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/andyredo/ai-edr/server/internal/sigma"
)

type SigmaRule struct {
	ID   string `json:"id"`
	YAML string `json:"yaml"`
}

type YaraRule struct {
	ID     string `json:"id"`
	Source string `json:"source"`
}

type IOC struct {
	SHA256  []string `json:"sha256"`
	Domains []string `json:"domains"`
	IPs     []string `json:"ips"`
}

// Bundle is the signed rule bundle (contract section 3). Version is an
// integer; by convention a unix timestamp so it is monotonic.
type Bundle struct {
	Version   int64       `json:"version"`
	SignedAt  string      `json:"signed_at"`
	Sigma     []SigmaRule `json:"sigma"`
	Yara      []YaraRule  `json:"yara"`
	IOC       IOC         `json:"ioc"`
	Signature string      `json:"signature,omitempty"`
}

// SignedBytes returns the canonical JSON of every field except "signature".
// It works on the raw JSON so unknown fields are covered as well.
func SignedBytes(raw []byte) ([]byte, error) {
	var m map[string]any
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	delete(m, "signature")
	enc, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	return Canonical(enc)
}

// Sign signs the bundle and returns the full JSON document.
func Sign(b *Bundle, priv ed25519.PrivateKey) ([]byte, error) {
	b.Signature = ""
	normalise(b)
	raw, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	msg, err := SignedBytes(raw)
	if err != nil {
		return nil, err
	}
	b.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))
	return json.Marshal(b)
}

// Verify checks the signature of a raw bundle document and returns it parsed.
func Verify(raw []byte, pub ed25519.PublicKey) (*Bundle, error) {
	var b Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, fmt.Errorf("bundle json: %w", err)
	}
	if b.Signature == "" {
		return nil, errors.New("bundle is not signed")
	}
	sig, err := base64.StdEncoding.DecodeString(b.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errors.New("malformed signature")
	}
	msg, err := SignedBytes(raw)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(pub, msg, sig) {
		return nil, errors.New("signature verification failed")
	}
	return &b, nil
}

func normalise(b *Bundle) {
	if b.Sigma == nil {
		b.Sigma = []SigmaRule{}
	}
	if b.Yara == nil {
		b.Yara = []YaraRule{}
	}
	b.IOC.SHA256 = uniqSorted(b.IOC.SHA256, true)
	b.IOC.Domains = uniqSorted(b.IOC.Domains, true)
	b.IOC.IPs = uniqSorted(b.IOC.IPs, false)
}

func uniqSorted(in []string, lower bool) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		s = strings.TrimSpace(s)
		if lower {
			s = strings.ToLower(s)
		}
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// Build assembles an unsigned bundle from a rules directory laid out as
//
//	<dir>/sigma/**/*.yml|yaml   (each rule is compiled to validate it)
//	<dir>/yara/**/*.yar|yara
//	<dir>/ioc.json  and/or <dir>/ioc/*.json   {"sha256":[],"domains":[],"ips":[]}
func Build(dir string, version int64, now time.Time) (*Bundle, error) {
	b := &Bundle{Version: version, SignedAt: now.UTC().Format(time.RFC3339)}
	seen := map[string]string{}
	err := walk(filepath.Join(dir, "sigma"), []string{".yml", ".yaml"}, func(path string, data []byte) error {
		r, err := sigma.Parse(data)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		id := r.ID
		if prev, dup := seen[id]; dup {
			return fmt.Errorf("duplicate sigma id %q in %s and %s", id, prev, path)
		}
		seen[id] = path
		b.Sigma = append(b.Sigma, SigmaRule{ID: id, YAML: string(data)})
		return nil
	})
	if err != nil {
		return nil, err
	}
	err = walk(filepath.Join(dir, "yara"), []string{".yar", ".yara"}, func(path string, data []byte) error {
		id := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
		b.Yara = append(b.Yara, YaraRule{ID: id, Source: string(data)})
		return nil
	})
	if err != nil {
		return nil, err
	}
	iocFiles := []string{filepath.Join(dir, "ioc.json")}
	if m, _ := filepath.Glob(filepath.Join(dir, "ioc", "*.json")); m != nil {
		sort.Strings(m)
		iocFiles = append(iocFiles, m...)
	}
	for _, f := range iocFiles {
		data, err := os.ReadFile(f)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var i IOC
		if err := json.Unmarshal(data, &i); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		b.IOC.SHA256 = append(b.IOC.SHA256, i.SHA256...)
		b.IOC.Domains = append(b.IOC.Domains, i.Domains...)
		b.IOC.IPs = append(b.IOC.IPs, i.IPs...)
	}
	sort.Slice(b.Sigma, func(i, j int) bool { return b.Sigma[i].ID < b.Sigma[j].ID })
	sort.Slice(b.Yara, func(i, j int) bool { return b.Yara[i].ID < b.Yara[j].ID })
	normalise(b)
	return b, nil
}

func walk(root string, exts []string, fn func(path string, data []byte) error) error {
	if _, err := os.Stat(root); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var files []string
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		for _, e := range exts {
			if strings.EqualFold(filepath.Ext(p), e) {
				files = append(files, p)
				break
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	sort.Strings(files)
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		if len(data) > 1<<20 {
			return fmt.Errorf("%s: rule file larger than 1 MiB", f)
		}
		if err := fn(f, data); err != nil {
			return err
		}
	}
	return nil
}

// GenerateKey creates an Ed25519 keypair.
func GenerateKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// Key file formats: base64 (standard, padded) of the raw 32-byte public key,
// and base64 of the 32-byte private seed. One line each, trailing newline ok.

func EncodePublic(pub ed25519.PublicKey) string { return base64.StdEncoding.EncodeToString(pub) }
func EncodePrivate(priv ed25519.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(priv.Seed())
}

func ParsePublic(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("invalid ed25519 public key (want base64 of 32 raw bytes)")
	}
	return ed25519.PublicKey(b), nil
}

func ParsePrivate(s string) (ed25519.PrivateKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.SeedSize {
		return nil, errors.New("invalid ed25519 private key (want base64 of 32-byte seed)")
	}
	return ed25519.NewKeyFromSeed(b), nil
}

func LoadPublic(path string) (ed25519.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParsePublic(string(b))
}

func LoadPrivate(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParsePrivate(string(b))
}
