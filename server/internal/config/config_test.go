package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestExampleConfigLoads(t *testing.T) {
	t.Setenv("CLICKHOUSE_PASSWORD", "pw")
	c, err := Load(filepath.Join("..", "..", "..", "deploy", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Sink.Type != "clickhouse" || c.Sink.ClickHouse.DSN != "clickhouse://edr:pw@clickhouse:9000/edr" || c.AI.Model != "claude-sonnet-5-5" ||
		c.AgentAPI.CertValidity != 2160*time.Hour || c.Detect.HostWindow != 10*time.Minute {
		t.Fatalf("%+v", c)
	}
}

func TestEnvOverridesAndValidation(t *testing.T) {
	f := filepath.Join(t.TempDir(), "c.yaml")
	_ = os.WriteFile(f, []byte("listen: ':1'\nagent_api: {dev_auth: false}\n"), 0o600)
	t.Setenv("EDR_LISTEN", ":9999")
	t.Setenv("EDR_AGENT_API_DEV_AUTH", "true")
	t.Setenv("EDR_AGENT_API_RATE_LIMIT_RPS", "2.5")
	t.Setenv("EDR_DETECT_HOST_WINDOW", "3m")
	t.Setenv("EDR_TLS_HOSTNAMES", "a.example, b.example")
	t.Setenv("EDR_ADMIN_API_KEY", "k")
	c, err := Load(f)
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != ":9999" || !c.AgentAPI.DevAuth || c.AgentAPI.RateLimitRPS != 2.5 || c.Detect.HostWindow != 3*time.Minute ||
		len(c.TLS.Hostnames) != 2 || c.TLS.Hostnames[1] != "b.example" || len(c.Console.APIKeys) != 1 || c.Console.APIKeys[0].Role != "admin" {
		t.Fatalf("%+v", c)
	}
	_ = os.WriteFile(f, []byte("bogus_key: 1\n"), 0o600)
	if _, err := Load(f); err == nil {
		t.Fatal("unknown keys must be rejected")
	}
	_ = os.WriteFile(f, []byte("policy: {mode: yolo}\n"), 0o600)
	if _, err := Load(f); err == nil {
		t.Fatal("bad policy mode must be rejected")
	}
}
