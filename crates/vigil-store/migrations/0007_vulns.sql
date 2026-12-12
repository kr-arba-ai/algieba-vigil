-- 취약점: package inventories agents report, the OSV advisories that match
-- them, and exploitation signals (CISA KEV, FIRST EPSS) per CVE.

-- One row per agent that reported packages; the last lookup's outcome.
CREATE TABLE host_inventory (
    agent_id      UUID PRIMARY KEY,
    hostname      TEXT        NOT NULL,
    os_id         TEXT        NOT NULL,
    os_version    TEXT        NOT NULL,
    -- OSV ecosystem, NULL when the OS is not supported
    ecosystem     TEXT,
    addresses     TEXT[]      NOT NULL DEFAULT '{}',
    package_count INTEGER     NOT NULL,
    collected_at  TIMESTAMPTZ NOT NULL,
    received_at   TIMESTAMPTZ NOT NULL,
    scanned_at    TIMESTAMPTZ,
    scan_error    TEXT
);

-- Installed source packages, replaced on every report.
CREATE TABLE host_packages (
    agent_id UUID NOT NULL,
    name     TEXT NOT NULL,
    version  TEXT NOT NULL,
    PRIMARY KEY (agent_id, name)
);

-- OSV advisory cache (refetched after a week).
CREATE TABLE advisories (
    id          TEXT PRIMARY KEY,
    cve         TEXT,
    summary     TEXT        NOT NULL,
    priority    TEXT,
    cvss        REAL,
    cvss_vector TEXT,
    published   TEXT,
    modified    TEXT,
    -- [[source package, fixed version], ...]
    fixed       JSONB       NOT NULL,
    fetched_at  TIMESTAMPTZ NOT NULL
);
CREATE INDEX advisories_cve ON advisories (cve);

-- What each host has now. A row disappears when the package is updated
-- past the fix (the next lookup no longer returns it).
CREATE TABLE host_vulns (
    agent_id      UUID        NOT NULL,
    package       TEXT        NOT NULL,
    advisory_id   TEXT        NOT NULL,
    version       TEXT        NOT NULL,
    fixed_version TEXT,
    first_seen    TIMESTAMPTZ NOT NULL,
    last_seen     TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (agent_id, package, advisory_id)
);

CREATE TABLE cve_intel (
    cve             TEXT PRIMARY KEY,
    kev             BOOLEAN     NOT NULL DEFAULT false,
    kev_added       TEXT,
    ransomware      BOOLEAN     NOT NULL DEFAULT false,
    epss            REAL,
    epss_percentile REAL,
    updated_at      TIMESTAMPTZ NOT NULL
);
