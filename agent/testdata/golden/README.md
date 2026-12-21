Golden vectors produced by the Go server, verified by
`crates/edr-core/tests/golden_server_bundle.rs`. Regenerate:

    cd server && go build -o /tmp/edr-server ./cmd/edr-server
    printf 'data_dir: /tmp/edr-golden\n' > /tmp/edr-golden.yaml
    /tmp/edr-server keygen -config /tmp/edr-golden.yaml
    /tmp/edr-server sign-rules -config /tmp/edr-golden.yaml --dir ../rules --out ../agent/testdata/golden/server_bundle.json
    cp /tmp/edr-golden/rules.pub ../agent/testdata/golden/server_rules.pub
