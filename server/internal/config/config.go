// Package config loads the YAML configuration with environment overrides.
package config

import (
	"fmt"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	DataDir   string     `yaml:"data_dir"`
	Listen    string     `yaml:"listen"`
	PublicURL string     `yaml:"public_url"`
	LogLevel  string     `yaml:"log_level"`
	TLS       TLS        `yaml:"tls"`
	AgentAPI  AgentAPI   `yaml:"agent_api"`
	Console   Console    `yaml:"console"`
	Policy    Policy     `yaml:"policy"`
	Rules     Rules      `yaml:"rules"`
	Sink      Sink       `yaml:"sink"`
	Detect    Detect     `yaml:"detect"`
	Exporters []Exporter `yaml:"exporters"`
	AI        AI         `yaml:"ai"`
}

type TLS struct {
	Disable   bool     `yaml:"disable"` // plaintext HTTP; development only
	CertFile  string   `yaml:"cert_file"`
	KeyFile   string   `yaml:"key_file"`
	Hostnames []string `yaml:"hostnames"` // SANs for the auto-issued server cert
}

type AgentAPI struct {
	DevAuth              bool          `yaml:"dev_auth"` // accept X-Agent-Id/X-Agent-Key
	MaxBodyBytes         int64         `yaml:"max_body_bytes"`
	MaxDecompressedBytes int64         `yaml:"max_decompressed_bytes"`
	MaxEventsPerRequest  int           `yaml:"max_events_per_request"`
	RateLimitRPS         float64       `yaml:"rate_limit_rps"`
	RateLimitBurst       int           `yaml:"rate_limit_burst"`
	CertValidity         time.Duration `yaml:"cert_validity"`
	EnrollRatePerMin     int           `yaml:"enroll_rate_per_min"`
}

type APIKey struct {
	Name      string `yaml:"name"`
	Key       string `yaml:"key"`        // plaintext (prefer key_sha256)
	KeySHA256 string `yaml:"key_sha256"` // hex sha256 of the key
	Role      string `yaml:"role"`       // admin | analyst | viewer
}

type Console struct {
	Listen       string   `yaml:"listen"` // empty: share the agent listener
	TLS          TLS      `yaml:"tls"`
	APIKeys      []APIKey `yaml:"api_keys"`
	AllowOrigins []string `yaml:"allow_origins"`
}

type Policy struct {
	Mode               string   `yaml:"mode"` // detect | prevent
	UploadIntervalS    int      `yaml:"upload_interval_s"`
	MaxQueueMB         int      `yaml:"max_queue_mb"`
	ScriptCapture      bool     `yaml:"script_capture"`
	ExcerptBytes       int      `yaml:"excerpt_bytes"`
	ExclusionPaths     []string `yaml:"exclusion_paths"`
	ExclusionProcesses []string `yaml:"exclusion_process_names"`
	IsolationAllowlist []string `yaml:"isolation_allowlist"`
}

type Rules struct {
	PublicKeyFile  string `yaml:"public_key_file"`  // default <data_dir>/rules.pub
	PrivateKeyFile string `yaml:"private_key_file"` // optional; lets the server sign uploads
}

type Sink struct {
	Type       string   `yaml:"type"` // file | clickhouse | none
	File       FileSink `yaml:"file"`
	ClickHouse CHSink   `yaml:"clickhouse"`
}

type FileSink struct {
	Dir       string `yaml:"dir"`
	MaxFileMB int    `yaml:"max_file_mb"`
	MaxFiles  int    `yaml:"max_files"`
}

type CHSink struct {
	DSN           string        `yaml:"dsn"`
	Table         string        `yaml:"table"`
	BatchSize     int           `yaml:"batch_size"`
	FlushInterval time.Duration `yaml:"flush_interval"`
	QueueSize     int           `yaml:"queue_size"`
}

type Detect struct {
	ServerSideSigma bool          `yaml:"server_side_sigma"`
	HostThreshold   int           `yaml:"host_threshold"` // N detections ...
	HostWindow      time.Duration `yaml:"host_window"`    // ... within T
	HashHosts       int           `yaml:"hash_hosts"`     // K hosts
	HashWindow      time.Duration `yaml:"hash_window"`
	DedupeWindow    time.Duration `yaml:"dedupe_window"`
}

type Filter struct {
	Classes     []string `yaml:"classes"`
	MinSeverity int      `yaml:"min_severity"`
}

type TLSClient struct {
	CAFile             string `yaml:"ca_file"`
	InsecureSkipVerify bool   `yaml:"insecure_skip_verify"`
}

// Exporter is a flat config shared by every exporter type; each type uses the
// subset it needs (documented in deploy/config.example.yaml).
type Exporter struct {
	Name   string    `yaml:"name"`
	Type   string    `yaml:"type"` // splunk_hec|syslog|kafka|webhook|elasticsearch|sentinel|s3|ocsf
	Filter Filter    `yaml:"filter"`
	TLS    TLSClient `yaml:"tls"`

	QueueSize       int           `yaml:"queue_size"`
	BatchSize       int           `yaml:"batch_size"`
	BatchBytes      int           `yaml:"batch_bytes"`
	FlushInterval   time.Duration `yaml:"flush_interval"`
	MaxRetries      int           `yaml:"max_retries"`
	RetryBase       time.Duration `yaml:"retry_base"`
	RetryMax        time.Duration `yaml:"retry_max"`
	Timeout         time.Duration `yaml:"timeout"`
	DeadLetterDir   string        `yaml:"dead_letter_dir"`
	DeadLetterMaxMB int           `yaml:"dead_letter_max_mb"`

	// HTTP style
	URL      string            `yaml:"url"`
	Token    string            `yaml:"token"` // HEC token / bearer
	Headers  map[string]string `yaml:"headers"`
	Index    string            `yaml:"index"` // splunk index / elastic index
	Source   string            `yaml:"source"`
	Username string            `yaml:"username"`
	Password string            `yaml:"password"`
	APIKey   string            `yaml:"api_key"`
	Secret   string            `yaml:"secret"` // webhook HMAC secret

	// syslog
	Address  string `yaml:"address"`
	Network  string `yaml:"network"` // tcp | tls
	Format   string `yaml:"format"`  // rfc5424 | cef  (syslog); raw | ocsf (others)
	Framing  string `yaml:"framing"` // newline | octet
	Facility int    `yaml:"facility"`

	// kafka
	Brokers  []string `yaml:"brokers"`
	Topic    string   `yaml:"topic"`
	SASLMech string   `yaml:"sasl_mechanism"` // plain | scram-sha-256 | scram-sha-512
	UseTLS   bool     `yaml:"use_tls"`

	// sentinel
	TenantID     string `yaml:"tenant_id"`
	ClientID     string `yaml:"client_id"`
	ClientSecret string `yaml:"client_secret"`
	DCEURL       string `yaml:"dce_url"`
	DCRID        string `yaml:"dcr_immutable_id"`
	Stream       string `yaml:"stream"`
	TokenURL     string `yaml:"token_url"`

	// s3
	Endpoint     string `yaml:"endpoint"`
	Region       string `yaml:"region"`
	Bucket       string `yaml:"bucket"`
	Prefix       string `yaml:"prefix"`
	AccessKey    string `yaml:"access_key"`
	SecretKey    string `yaml:"secret_key"`
	SessionToken string `yaml:"session_token"`
	PathStyle    bool   `yaml:"path_style"`
}

type AI struct {
	Provider      string        `yaml:"provider"` // none | anthropic | openai
	Model         string        `yaml:"model"`
	BaseURL       string        `yaml:"base_url"`
	APIKeyEnv     string        `yaml:"api_key_env"`
	Timeout       time.Duration `yaml:"timeout"`
	MaxTokens     int           `yaml:"max_tokens"`
	MaxInputBytes int           `yaml:"max_input_bytes"`
	LLMMinScore   int           `yaml:"llm_min_score"` // heuristic score below which scripts skip the LLM
	CacheSize     int           `yaml:"cache_size"`
	CacheTTL      time.Duration `yaml:"cache_ttl"`
	MaxConcurrent int           `yaml:"max_concurrent"`
}

// Default returns a config with safe defaults.
func Default() *Config {
	return &Config{
		DataDir: "./data", Listen: ":8443", LogLevel: "info",
		AgentAPI: AgentAPI{
			MaxBodyBytes: 8 << 20, MaxDecompressedBytes: 64 << 20, MaxEventsPerRequest: 20000,
			RateLimitRPS: 20, RateLimitBurst: 40, CertValidity: 90 * 24 * time.Hour, EnrollRatePerMin: 30,
		},
		Policy: Policy{Mode: "detect", UploadIntervalS: 5, MaxQueueMB: 256, ScriptCapture: true, ExcerptBytes: 4096},
		Sink:   Sink{Type: "file", File: FileSink{MaxFileMB: 128, MaxFiles: 64}, ClickHouse: CHSink{Table: "edr.events", BatchSize: 5000, FlushInterval: 2 * time.Second, QueueSize: 200000}},
		Detect: Detect{ServerSideSigma: true, HostThreshold: 5, HostWindow: 10 * time.Minute, HashHosts: 3, HashWindow: 24 * time.Hour, DedupeWindow: time.Minute},
		AI: AI{Provider: "none", Model: "claude-sonnet-5-5", Timeout: 60 * time.Second, MaxTokens: 1500,
			MaxInputBytes: 24 << 10, LLMMinScore: 15, CacheSize: 1000, CacheTTL: 24 * time.Hour, MaxConcurrent: 4},
	}
}

var envRef = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// Load reads a YAML file (empty path uses defaults), expands ${VAR}
// references, and applies EDR_* environment overrides.
func Load(path string) (*Config, error) {
	c := Default()
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		expanded := envRef.ReplaceAllStringFunc(string(data), func(m string) string {
			return os.Getenv(envRef.FindStringSubmatch(m)[1])
		})
		dec := yaml.NewDecoder(strings.NewReader(expanded))
		dec.KnownFields(true)
		if err := dec.Decode(c); err != nil && err.Error() != "EOF" {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
	}
	if err := ApplyEnv(c, "EDR", os.Getenv); err != nil {
		return nil, err
	}
	if k := os.Getenv("EDR_ADMIN_API_KEY"); k != "" {
		c.Console.APIKeys = append(c.Console.APIKeys, APIKey{Name: "env-admin", Key: k, Role: "admin"})
	}
	return c, c.Validate()
}

// ApplyEnv sets scalar fields from env vars named PREFIX_PATH_TO_FIELD,
// e.g. EDR_AGENT_API_DEV_AUTH=true. Slices of structs are not overridable.
func ApplyEnv(c any, prefix string, get func(string) string) error {
	return applyEnv(reflect.ValueOf(c).Elem(), prefix, get)
}

func applyEnv(v reflect.Value, prefix string, get func(string) string) error {
	t := v.Type()
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag := strings.Split(f.Tag.Get("yaml"), ",")[0]
		if tag == "" || tag == "-" {
			continue
		}
		name := prefix + "_" + strings.ToUpper(tag)
		fv := v.Field(i)
		if f.Type.Kind() == reflect.Struct {
			if err := applyEnv(fv, name, get); err != nil {
				return err
			}
			continue
		}
		val := get(name)
		if val == "" {
			continue
		}
		switch {
		case f.Type == reflect.TypeOf(time.Duration(0)):
			d, err := time.ParseDuration(val)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			fv.SetInt(int64(d))
		case f.Type.Kind() == reflect.String:
			fv.SetString(val)
		case f.Type.Kind() == reflect.Bool:
			b, err := strconv.ParseBool(val)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			fv.SetBool(b)
		case f.Type.Kind() == reflect.Int || f.Type.Kind() == reflect.Int64:
			n, err := strconv.ParseInt(val, 10, 64)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			fv.SetInt(n)
		case f.Type.Kind() == reflect.Float64:
			n, err := strconv.ParseFloat(val, 64)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			fv.SetFloat(n)
		case f.Type == reflect.TypeOf([]string{}):
			var out []string
			for _, p := range strings.Split(val, ",") {
				if p = strings.TrimSpace(p); p != "" {
					out = append(out, p)
				}
			}
			fv.Set(reflect.ValueOf(out))
		}
	}
	return nil
}

func (c *Config) Validate() error {
	switch c.Policy.Mode {
	case "detect", "prevent":
	default:
		return fmt.Errorf("policy.mode must be detect or prevent")
	}
	switch c.Sink.Type {
	case "file", "clickhouse", "none":
	default:
		return fmt.Errorf("sink.type must be file, clickhouse or none")
	}
	switch c.AI.Provider {
	case "none", "anthropic", "openai", "":
	default:
		return fmt.Errorf("ai.provider must be none, anthropic or openai")
	}
	for i, k := range c.Console.APIKeys {
		if k.Key == "" && k.KeySHA256 == "" {
			return fmt.Errorf("console.api_keys[%d] has no key", i)
		}
		switch k.Role {
		case "admin", "analyst", "viewer":
		default:
			return fmt.Errorf("console.api_keys[%d].role must be admin, analyst or viewer", i)
		}
	}
	seen := map[string]bool{}
	for i, e := range c.Exporters {
		if e.Name == "" {
			return fmt.Errorf("exporters[%d] needs a name", i)
		}
		if seen[e.Name] {
			return fmt.Errorf("duplicate exporter name %q", e.Name)
		}
		seen[e.Name] = true
	}
	return nil
}
