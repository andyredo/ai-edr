# Sentinel EDR (working name)

A lightweight, open, cross-platform endpoint detection and response platform.

- **Agent** (`agent/`, Rust): silent service for Linux, Windows and macOS. Telemetry, script following, local Sigma detections, IOC matching, kill, quarantine and host isolation. Release binary is about 5.4 MiB.
- **Server** (`server/`, Go): enrollment with mTLS, ingest, server-side detections and correlation, signed rule bundles, exporters (Splunk HEC, syslog CEF, Kafka, webhook, Elasticsearch/OpenSearch, Microsoft Sentinel, S3, OCSF), AI triage and script intent analysis, web console.
- **Rules** (`rules/`): Sigma subset and YARA.
- **Browser** (`browser/`): Manifest V3 sensor extension with native messaging to the agent.

Read [docs/PLAN.md](docs/PLAN.md) for the architecture and roadmap, and [docs/CONTRACTS.md](docs/CONTRACTS.md) for the interfaces between components.

## Quick start (development)

```sh
# Server
cd server
go run ./cmd/edr-server keygen
go run ./cmd/edr-server sign-rules --dir ../rules --out bundle.json
go run ./cmd/edr-server serve --config ../deploy/config.example.yaml

# Agent (Linux)
cd agent
cargo build --release
sudo ./target/release/sentinel enroll --server https://localhost:8443 --token <token>
sudo ./target/release/sentinel run

# Offline rule test
./target/release/sentinel test-rules ../rules/sigma testdata/events.ndjson
```

## Status

Phase 1 scaffold. Linux and server code are built and tested here. Windows code type-checks for the Windows target. macOS code is written but has not yet been compiled or run on a Mac. See the validation checklists in `docs/windows-sensor.md` and `docs/macos-sensor.md`.
