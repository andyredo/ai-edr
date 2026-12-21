// Command edr-server is the ai-edr control plane.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/andyredo/ai-edr/server/internal/ai"
	"github.com/andyredo/ai-edr/server/internal/api"
	"github.com/andyredo/ai-edr/server/internal/bundle"
	"github.com/andyredo/ai-edr/server/internal/config"
	"github.com/andyredo/ai-edr/server/internal/detect"
	"github.com/andyredo/ai-edr/server/internal/export"
	"github.com/andyredo/ai-edr/server/internal/pipeline"
	"github.com/andyredo/ai-edr/server/internal/pki"
	"github.com/andyredo/ai-edr/server/internal/store"
)

const usage = `edr-server <command> [flags]

Commands:
  serve        run the control plane
  keygen       generate the Ed25519 rule-signing keypair
  sign-rules   build and sign a rule bundle from a rules directory
  load-rules   verify and install a signed bundle into the local database
  token create create an enrollment token

Common flag: -config <file> (YAML; env EDR_* overrides apply)
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = cmdServe(os.Args[2:])
	case "keygen":
		err = cmdKeygen(os.Args[2:])
	case "sign-rules":
		err = cmdSignRules(os.Args[2:])
	case "load-rules":
		err = cmdLoadRules(os.Args[2:])
	case "token":
		if len(os.Args) < 3 || os.Args[2] != "create" {
			fmt.Fprint(os.Stderr, "usage: edr-server token create [-ttl 24h] [-uses 1] [-note text]\n")
			os.Exit(2)
		}
		err = cmdTokenCreate(os.Args[3:])
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func loadCfg(fs *flag.FlagSet, args []string) (*config.Config, error) {
	path := fs.String("config", os.Getenv("EDR_CONFIG"), "path to YAML config")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	return config.Load(*path)
}

func logger(level string) *slog.Logger {
	var l slog.Level
	_ = l.UnmarshalText([]byte(level))
	return slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: l}))
}

// ---------- keygen ----------

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out-dir", "", "directory for rules.key / rules.pub (default: data_dir)")
	force := fs.Bool("force", false, "overwrite existing keys")
	cfg, err := loadCfg(fs, args)
	if err != nil {
		return err
	}
	dir := *out
	if dir == "" {
		dir = cfg.DataDir
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	privPath, pubPath := filepath.Join(dir, "rules.key"), filepath.Join(dir, "rules.pub")
	if _, err := os.Stat(privPath); err == nil && !*force {
		return fmt.Errorf("%s exists (use -force to overwrite; agents pinned to the old key will reject new bundles)", privPath)
	}
	pub, priv, err := bundle.GenerateKey()
	if err != nil {
		return err
	}
	if err := os.WriteFile(privPath, []byte(bundle.EncodePrivate(priv)+"\n"), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(pubPath, []byte(bundle.EncodePublic(pub)+"\n"), 0o644); err != nil {
		return err
	}
	fmt.Printf("private key (keep offline/secret): %s\npublic key  (ship to agents as /etc/sentinel/rules.pub): %s\npublic key base64: %s\n", privPath, pubPath, bundle.EncodePublic(pub))
	return nil
}

func rulesKeyPaths(cfg *config.Config) (priv, pub string) {
	priv, pub = cfg.Rules.PrivateKeyFile, cfg.Rules.PublicKeyFile
	if priv == "" {
		priv = filepath.Join(cfg.DataDir, "rules.key")
	}
	if pub == "" {
		pub = filepath.Join(cfg.DataDir, "rules.pub")
	}
	return
}

// ---------- sign-rules ----------

func cmdSignRules(args []string) error {
	fs := flag.NewFlagSet("sign-rules", flag.ExitOnError)
	dir := fs.String("dir", "../rules", "rules directory (sigma/, yara/, ioc.json)")
	out := fs.String("out", "bundle.json", "output file")
	keyPath := fs.String("key", "", "private key file (default: rules.private_key_file or data_dir/rules.key)")
	version := fs.Int64("version", 0, "bundle version (default: current unix time)")
	cfg, err := loadCfg(fs, args)
	if err != nil {
		return err
	}
	if *keyPath == "" {
		*keyPath, _ = rulesKeyPaths(cfg)
	}
	priv, err := bundle.LoadPrivate(*keyPath)
	if err != nil {
		return fmt.Errorf("load signing key: %w", err)
	}
	now := time.Now()
	if *version == 0 {
		*version = now.Unix()
	}
	b, err := bundle.Build(*dir, *version, now)
	if err != nil {
		return err
	}
	raw, err := bundle.Sign(b, priv)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, raw, 0o644); err != nil {
		return err
	}
	fmt.Printf("wrote %s: version=%d sigma=%d yara=%d ioc(sha256=%d domains=%d ips=%d)\n", *out, b.Version, len(b.Sigma), len(b.Yara),
		len(b.IOC.SHA256), len(b.IOC.Domains), len(b.IOC.IPs))
	return nil
}

func cmdLoadRules(args []string) error {
	fs := flag.NewFlagSet("load-rules", flag.ExitOnError)
	file := fs.String("file", "bundle.json", "signed bundle")
	cfg, err := loadCfg(fs, args)
	if err != nil {
		return err
	}
	_, pubPath := rulesKeyPaths(cfg)
	pub, err := bundle.LoadPublic(pubPath)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	b, err := bundle.Verify(raw, pub)
	if err != nil {
		return err
	}
	st, err := store.Open(cfg.DataDir)
	if err != nil {
		return err
	}
	defer st.Close()
	if cur, _, err := st.ActiveRules(context.Background()); err == nil && b.Version <= cur {
		return fmt.Errorf("bundle version %d is not greater than active version %d", b.Version, cur)
	}
	if err := st.InsertRuleVersion(context.Background(), store.RuleVersion{Version: b.Version, SignedAt: b.SignedAt,
		SigmaCount: len(b.Sigma), YaraCount: len(b.Yara), UploadedBy: "cli"}, raw); err != nil {
		return err
	}
	fmt.Printf("installed bundle version %d (restart or re-upload via API for server-side rules to reload)\n", b.Version)
	return nil
}

// ---------- token create ----------

func cmdTokenCreate(args []string) error {
	fs := flag.NewFlagSet("token create", flag.ExitOnError)
	ttl := fs.Duration("ttl", 24*time.Hour, "token lifetime")
	uses := fs.Int("uses", 1, "maximum number of enrollments")
	note := fs.String("note", "", "free-text note")
	cfg, err := loadCfg(fs, args)
	if err != nil {
		return err
	}
	st, err := store.Open(cfg.DataDir)
	if err != nil {
		return err
	}
	defer st.Close()
	tok, t, err := st.CreateToken(context.Background(), *ttl, *uses, *note)
	if err != nil {
		return err
	}
	fmt.Printf("%s\n(expires %s, max uses %d)\n", tok, t.ExpiresAt.Format(time.RFC3339), t.MaxUses)
	return nil
}

// ---------- serve ----------

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cfg, err := loadCfg(fs, args)
	if err != nil {
		return err
	}
	log := logger(cfg.LogLevel)
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	st, err := store.Open(cfg.DataDir)
	if err != nil {
		return err
	}
	defer st.Close()
	ca, err := pki.LoadOrCreate(filepath.Join(cfg.DataDir, "pki"))
	if err != nil {
		return err
	}

	// telemetry sink
	var sink store.Sink
	var searcher store.Searcher
	switch cfg.Sink.Type {
	case "clickhouse":
		c := cfg.Sink.ClickHouse
		ch, err := store.NewCHSink(store.CHConfig{DSN: c.DSN, Table: c.Table, BatchSize: c.BatchSize, FlushInterval: c.FlushInterval,
			QueueSize: c.QueueSize, DLQPath: filepath.Join(cfg.DataDir, "clickhouse-dead-letter.ndjson")}, log)
		if err != nil {
			return err
		}
		sink, searcher = ch, ch
	case "none":
		n := store.NullSink{}
		sink, searcher = n, n
	default:
		dir := cfg.Sink.File.Dir
		if dir == "" {
			dir = filepath.Join(cfg.DataDir, "events")
		}
		fsink, err := store.NewFileSink(dir, cfg.Sink.File.MaxFileMB, cfg.Sink.File.MaxFiles)
		if err != nil {
			return err
		}
		sink, searcher = fsink, fsink
	}
	defer sink.Close()

	engine := detect.New(detect.Config{ServerSideSigma: cfg.Detect.ServerSideSigma, HostThreshold: cfg.Detect.HostThreshold,
		HostWindow: cfg.Detect.HostWindow, HashHosts: cfg.Detect.HashHosts, HashWindow: cfg.Detect.HashWindow, DedupeWindow: cfg.Detect.DedupeWindow}, st, log)

	privPath, pubPath := rulesKeyPaths(cfg)
	var pub ed25519.PublicKey
	var priv ed25519.PrivateKey
	if pub, err = bundle.LoadPublic(pubPath); err != nil {
		log.Warn("rules public key not loaded: bundle upload disabled (run `edr-server keygen`)", "path", pubPath)
		pub = nil
	}
	if p, err := bundle.LoadPrivate(privPath); err == nil {
		priv = p
		if pub == nil {
			pub = p.Public().(ed25519.PublicKey)
		}
	}
	if _, raw, err := st.ActiveRules(context.Background()); err == nil && pub != nil {
		if b, err := bundle.Verify(raw, pub); err != nil {
			log.Error("stored rules bundle failed verification; ignoring", "err", err)
		} else {
			log.Info("loaded rules bundle", "version", b.Version, "server_side_rules", engine.LoadBundle(b))
		}
	}

	exp, err := export.New(cfg.Exporters, filepath.Join(cfg.DataDir, "dead-letter"), log)
	if err != nil {
		return err
	}

	prov, err := ai.NewProvider(cfg.AI)
	if err != nil {
		return err
	}
	svc := ai.NewService(ai.Config{Provider: prov, MaxInputBytes: cfg.AI.MaxInputBytes, MaxTokens: cfg.AI.MaxTokens, LLMMinScore: cfg.AI.LLMMinScore,
		CacheSize: cfg.AI.CacheSize, CacheTTL: cfg.AI.CacheTTL, MaxConcurrent: cfg.AI.MaxConcurrent})

	pipe := &pipeline.Pipeline{Sink: sink, Detect: engine, Export: exp, Log: log}
	srv := api.New(api.Deps{Cfg: cfg, Store: st, CA: ca, Pipe: pipe, Search: searcher, Detect: engine, AI: svc, Export: exp, Log: log, RulesPub: pub, RulesPriv: priv})

	if len(cfg.Console.APIKeys) == 0 {
		log.Warn("no console API keys configured: console API is unusable (set console.api_keys or EDR_ADMIN_API_KEY)")
	}
	if cfg.AgentAPI.DevAuth {
		log.Warn("agent_api.dev_auth is ON: agents may authenticate with X-Agent-Id/X-Agent-Key. Do not use in production.")
	}

	separate := cfg.Console.Listen != ""
	var servers []*http.Server
	errc := make(chan error, 2)
	run := func(s *http.Server, plain bool) {
		go func() {
			var err error
			if plain {
				err = s.ListenAndServe()
			} else {
				err = s.ListenAndServeTLS("", "")
			}
			if !errors.Is(err, http.ErrServerClosed) {
				errc <- err
			}
		}()
	}

	var serverCert tls.Certificate
	if !cfg.TLS.Disable {
		if cfg.TLS.CertFile != "" {
			serverCert, err = tls.LoadX509KeyPair(cfg.TLS.CertFile, cfg.TLS.KeyFile)
		} else {
			serverCert, err = ca.IssueServerCert(serverNames(cfg))
		}
		if err != nil {
			return err
		}
	} else {
		log.Warn("tls.disable is ON: plaintext HTTP, agents cannot use mTLS. Development only.")
	}

	agentSrv := api.NewHTTPServer(cfg.Listen, srv.AgentHandler(!separate), nil)
	if !cfg.TLS.Disable {
		agentSrv.TLSConfig = srv.TLSConfig(serverCert)
	}
	servers = append(servers, agentSrv)
	log.Info("agent API listening", "addr", cfg.Listen, "tls", !cfg.TLS.Disable, "console_shared", !separate)
	run(agentSrv, cfg.TLS.Disable)

	if separate {
		ccfg := cfg.Console.TLS
		csrv := api.NewHTTPServer(cfg.Console.Listen, srv.ConsoleHandler(), nil)
		if !ccfg.Disable {
			cert := serverCert
			if ccfg.CertFile != "" {
				if cert, err = tls.LoadX509KeyPair(ccfg.CertFile, ccfg.KeyFile); err != nil {
					return err
				}
			} else if cfg.TLS.Disable {
				if cert, err = ca.IssueServerCert(serverNames(cfg)); err != nil {
					return err
				}
			}
			csrv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
		} else {
			log.Warn("console TLS disabled: API keys travel in clear text")
		}
		servers = append(servers, csrv)
		log.Info("console listening", "addr", cfg.Console.Listen, "tls", !ccfg.Disable)
		run(csrv, ccfg.Disable)
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	select {
	case s := <-sig:
		log.Info("shutting down", "signal", s.String())
	case err := <-errc:
		log.Error("listener failed", "err", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(ctx)
	}
	exp.Close(20 * time.Second)
	return nil
}

func serverNames(cfg *config.Config) []string {
	names := append([]string{"localhost", "127.0.0.1", "::1"}, cfg.TLS.Hostnames...)
	if u, err := url.Parse(cfg.PublicURL); err == nil && u.Hostname() != "" {
		names = append(names, u.Hostname())
	}
	if h, err := os.Hostname(); err == nil {
		names = append(names, h)
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && !ipn.IP.IsLinkLocalUnicast() {
				names = append(names, ipn.IP.String())
			}
		}
	}
	return names
}

var _ = strconv.Itoa
