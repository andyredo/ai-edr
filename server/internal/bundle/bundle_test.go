package bundle

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCanonicalGolden(t *testing.T) {
	in := `{ "b": [1, 2, {"z": null, "a": true}], "a": "x<y>&\u2028é\n\u0001\u007f\"\\", "n": 123 }`
	want := "{\"a\":\"x<y>&\u2028é\\n\\u0001\u007f\\\"\\\\\",\"b\":[1,2,{\"a\":true,\"z\":null}],\"n\":123}"
	got, err := Canonical([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	if _, err := Canonical([]byte(`{"v":1.5}`)); err == nil {
		t.Fatal("floats must be rejected")
	}
}

func TestSignVerifyRoundTrip(t *testing.T) {
	pub, priv, _ := GenerateKey()
	b := &Bundle{Version: 1700000000, SignedAt: "2025-01-01T00:00:00Z",
		Sigma: []SigmaRule{{ID: "r1", YAML: "title: a\n\"quoted\" <tag>\n"}},
		Yara:  []YaraRule{{ID: "y1", Source: "rule x { condition: true }"}},
		IOC:   IOC{SHA256: []string{"BB", "aa", "aa"}, IPs: []string{"1.2.3.4"}}}
	raw, err := Sign(b, priv)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Verify(raw, pub)
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != 1700000000 || len(got.IOC.SHA256) != 2 || got.IOC.SHA256[0] != "aa" || got.IOC.Domains == nil {
		t.Fatalf("%+v", got)
	}
	// An independent re-implementation of the documented algorithm (what the Rust agent does):
	var m map[string]any
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.UseNumber()
	_ = d.Decode(&m)
	delete(m, "signature")
	re, _ := json.Marshal(m) // Go sorts map keys; HTML escapes are undone by Canonical
	canon, _ := Canonical(re)
	want := `{"ioc":{"domains":[],"ips":["1.2.3.4"],"sha256":["aa","bb"]},"sigma":[{"id":"r1","yaml":"title: a\n\"quoted\" <tag>\n"}],"signed_at":"2025-01-01T00:00:00Z","version":1700000000,"yara":[{"id":"y1","source":"rule x { condition: true }"}]}`
	if string(canon) != want {
		t.Fatalf("canonical mismatch:\n%s\n%s", canon, want)
	}
	var j map[string]any
	_ = json.Unmarshal(raw, &j)
	sig := j["signature"].(string)
	if len(sig) != 88 { // base64 of 64 bytes
		t.Fatalf("signature length %d", len(sig))
	}
	// whitespace/key-order changes in transport must not matter
	var pretty map[string]any
	_ = json.Unmarshal(raw, &pretty)
	pr, _ := json.MarshalIndent(pretty, "", "  ")
	if _, err := Verify(pr, pub); err != nil {
		t.Fatalf("reformatted bundle should verify: %v", err)
	}
	// tamper
	bad := strings.Replace(string(raw), `"r1"`, `"r2"`, 1)
	if _, err := Verify([]byte(bad), pub); err == nil {
		t.Fatal("tampered bundle verified")
	}
	// wrong key
	pub2, _, _ := GenerateKey()
	if _, err := Verify(raw, pub2); err == nil {
		t.Fatal("wrong key verified")
	}
	// unsigned
	var uns Bundle
	_ = json.Unmarshal(raw, &uns)
	uns.Signature = ""
	ub, _ := json.Marshal(uns)
	if _, err := Verify(ub, pub); err == nil {
		t.Fatal("unsigned verified")
	}
}

func TestKeyEncoding(t *testing.T) {
	pub, priv, _ := GenerateKey()
	p2, err := ParsePublic(EncodePublic(pub))
	if err != nil || !pub.Equal(p2) {
		t.Fatal("pub")
	}
	k2, err := ParsePrivate(EncodePrivate(priv))
	if err != nil || !priv.Equal(k2) {
		t.Fatal("priv")
	}
	if _, err := ParsePublic("AAAA"); err == nil {
		t.Fatal("short key accepted")
	}
	_ = ed25519.PublicKeySize
}

func TestBuildFromDir(t *testing.T) {
	dir := t.TempDir()
	must := func(p, c string) {
		full := filepath.Join(dir, p)
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	must("sigma/linux/b.yml", "title: B\nid: b\ndetection: {s: {User: root}, condition: s}")
	must("sigma/a.yaml", "title: A\nid: a\ndetection: {s: {User: root}, condition: s}")
	must("yara/x.yar", "rule x { condition: true }")
	must("ioc.json", `{"sha256":["AA"],"domains":["Evil.example"]}`)
	b, err := Build(dir, 5, time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Sigma) != 2 || b.Sigma[0].ID != "a" || len(b.Yara) != 1 || b.IOC.Domains[0] != "evil.example" {
		t.Fatalf("%+v", b)
	}
	must("sigma/bad.yml", "title: bad\ndetection: {s: {User: root}, condition: nope}")
	if _, err := Build(dir, 5, time.Now()); err == nil {
		t.Fatal("invalid rule must fail the build")
	}
}
