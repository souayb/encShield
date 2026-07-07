CREATE EXTENSION IF NOT EXISTS "pgcrypto";
CREATE EXTENSION IF NOT EXISTS "citext";

CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email CITEXT UNIQUE,
    password_hash VARCHAR NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE devices (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID REFERENCES users (id) ON DELETE SET NULL,
    platform VARCHAR NOT NULL,
    model VARCHAR,
    os_version VARCHAR,
    install_id VARCHAR NOT NULL UNIQUE,
    last_seen_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE scan_results (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    device_id UUID NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    scan_type VARCHAR NOT NULL,
    overall_score INTEGER NOT NULL,
    score_band VARCHAR NOT NULL,
    category_scores JSONB NOT NULL,
    findings JSONB NOT NULL,
    raw_ruleset_version VARCHAR NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_scan_results_device_id_created_at ON scan_results (device_id, created_at DESC);

CREATE TABLE network_assessments (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_result_id UUID REFERENCES scan_results (id) ON DELETE CASCADE,
    ssid_hash VARCHAR,
    encryption_type VARCHAR,
    is_open_network BOOLEAN NOT NULL DEFAULT false,
    dns_config JSONB,
    vpn_active BOOLEAN NOT NULL DEFAULT false,
    vpn_protocol VARCHAR,
    tls_findings JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE threat_intel_queries (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    indicator_type VARCHAR NOT NULL,
    indicator_hash VARCHAR NOT NULL,
    verdict VARCHAR NOT NULL,
    provider VARCHAR NOT NULL,
    queried_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE reports (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_result_id UUID NOT NULL REFERENCES scan_results (id) ON DELETE CASCADE,
    storage_key VARCHAR NOT NULL,
    format VARCHAR NOT NULL DEFAULT 'pdf',
    generated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE monitoring_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    device_id UUID NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    event_type VARCHAR NOT NULL,
    detail JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_monitoring_events_device_id_created_at ON monitoring_events (device_id, created_at DESC);
