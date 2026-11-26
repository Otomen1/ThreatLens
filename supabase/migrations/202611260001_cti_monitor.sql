-- Private single-owner CTI monitoring. Run before enabling the integration.
BEGIN;
CREATE TABLE IF NOT EXISTS cti_state (
    id text PRIMARY KEY, owner_id text NOT NULL, payload text NOT NULL
);
CREATE TABLE IF NOT EXISTS cti_sources (
    id text PRIMARY KEY, owner_id text NOT NULL, payload text NOT NULL
);
CREATE TABLE IF NOT EXISTS cti_runs (
    id text PRIMARY KEY, owner_id text NOT NULL, provider_run_id text UNIQUE,
    started_epoch double precision NOT NULL, payload text NOT NULL
);
CREATE TABLE IF NOT EXISTS cti_posts (
    id text PRIMARY KEY, owner_id text NOT NULL,
    platform text NOT NULL DEFAULT 'x', external_id text NOT NULL,
    published_epoch double precision NOT NULL, category text NOT NULL,
    username text NOT NULL, priority text NOT NULL, verification text NOT NULL,
    malaysia integer NOT NULL, is_read integer NOT NULL, bookmarked integer NOT NULL,
    content_hash text NOT NULL, search_text text NOT NULL, payload text NOT NULL,
    UNIQUE(platform, external_id)
);
CREATE TABLE IF NOT EXISTS cti_reviews (
    id text PRIMARY KEY, owner_id text NOT NULL,
    post_id text NOT NULL REFERENCES cti_posts(id) ON DELETE CASCADE, payload text NOT NULL
);
CREATE INDEX IF NOT EXISTS cti_posts_filters
    ON cti_posts(owner_id, category, published_epoch DESC, id);
CREATE INDEX IF NOT EXISTS cti_posts_source ON cti_posts(owner_id, username, published_epoch);
CREATE INDEX IF NOT EXISTS cti_posts_review
    ON cti_posts(owner_id, verification, priority, published_epoch);
CREATE INDEX IF NOT EXISTS cti_posts_saved ON cti_posts(owner_id, bookmarked, published_epoch);
CREATE INDEX IF NOT EXISTS cti_posts_hash ON cti_posts(owner_id, username, content_hash);
CREATE INDEX IF NOT EXISTS cti_runs_owner ON cti_runs(owner_id, started_epoch DESC);
ALTER TABLE cti_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE cti_sources ENABLE ROW LEVEL SECURITY;
ALTER TABLE cti_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE cti_posts ENABLE ROW LEVEL SECURITY;
ALTER TABLE cti_reviews ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON cti_state, cti_sources, cti_runs, cti_posts, cti_reviews FROM anon, authenticated;
COMMIT;
