-- ai-edr telemetry schema for ClickHouse (>= 23.8).
-- Apply with:  clickhouse-client --multiquery < schema.sql
-- (docker-compose mounts this file into /docker-entrypoint-initdb.d.)

CREATE DATABASE IF NOT EXISTS edr;

CREATE TABLE IF NOT EXISTS edr.events
(
    time               DateTime64(9, 'UTC') CODEC(Delta, ZSTD(1)),
    id                 String CODEC(ZSTD(1)),
    agent_id           String CODEC(ZSTD(1)),
    hostname           String CODEC(ZSTD(1)),
    os                 LowCardinality(String),
    class              LowCardinality(String),
    activity           LowCardinality(String),
    severity           UInt8,

    -- extracted, commonly filtered columns
    process_uid        String CODEC(ZSTD(1)),
    process_parent_uid String CODEC(ZSTD(1)),
    process_pid        UInt32,
    process_name       String CODEC(ZSTD(1)),
    process_path       String CODEC(ZSTD(1)),
    process_cmd_line   String CODEC(ZSTD(3)),
    process_user       String CODEC(ZSTD(1)),
    process_sha256     String CODEC(ZSTD(1)),
    file_path          String CODEC(ZSTD(1)),
    file_sha256        String CODEC(ZSTD(1)),
    net_dst_ip         String CODEC(ZSTD(1)),
    net_dst_port       UInt16,
    net_hostname       String CODEC(ZSTD(1)),
    dns_query          String CODEC(ZSTD(1)),
    registry_key       String CODEC(ZSTD(1)),
    browser_domain     String CODEC(ZSTD(1)),
    rule_id            String CODEC(ZSTD(1)),

    -- the full event as sent by the agent (unknown fields preserved)
    raw                String CODEC(ZSTD(3)),

    ingested_at        DateTime DEFAULT now(),

    INDEX idx_sha256   process_sha256 TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_filesha  file_sha256    TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_dns      dns_query      TYPE tokenbf_v1(10240, 3, 0) GRANULARITY 4,
    INDEX idx_dstip    net_dst_ip     TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_pname    process_name   TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_puid     process_uid    TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_rule     rule_id        TYPE bloom_filter(0.01) GRANULARITY 4
)
ENGINE = MergeTree
PARTITION BY toDate(time)
ORDER BY (agent_id, time)
-- 30 days hot, then delete. To tier to cheap storage first, define a storage
-- policy with a 'cold' volume and use instead:
--   TTL toDateTime(time) + INTERVAL 30 DAY TO VOLUME 'cold',
--       toDateTime(time) + INTERVAL 365 DAY DELETE
TTL toDateTime(time) + INTERVAL 30 DAY DELETE
SETTINGS index_granularity = 8192, ttl_only_drop_parts = 1;
