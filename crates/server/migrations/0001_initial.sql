-- Organisation and identity. This is the only place that links a pseudonym to
-- a person; everything analytical refers to `pseud`.
CREATE TABLE teams (
    id    integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name  text NOT NULL UNIQUE
);

CREATE TABLE people (
    id          uuid PRIMARY KEY,
    pseud       text NOT NULL UNIQUE,
    -- Both are null for an account that nobody has been matched to yet.
    email       text UNIQUE,
    full_name   text,
    team_id     integer REFERENCES teams ON DELETE SET NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE devices (
    id                    text PRIMARY KEY,
    hostname              text NOT NULL,
    os                    text NOT NULL,
    status                text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    cert_fingerprint      text NOT NULL UNIQUE,
    -- Still accepted, in case the agent lost the answer to its renewal.
    previous_fingerprint  text UNIQUE,
    agent_version         text NOT NULL,
    policy_version        bigint NOT NULL DEFAULT 0,
    health                jsonb NOT NULL DEFAULT '{}',
    enrolled_at           timestamptz NOT NULL DEFAULT now(),
    last_seen_at          timestamptz
);

CREATE TABLE accounts (
    device_id  text NOT NULL REFERENCES devices ON DELETE CASCADE,
    os_user    text NOT NULL,
    person_id  uuid NOT NULL REFERENCES people ON DELETE CASCADE,
    PRIMARY KEY (device_id, os_user)
);
CREATE INDEX ON accounts (person_id);

CREATE TABLE enroll_tokens (
    token_hash  text PRIMARY KEY,
    label       text NOT NULL,
    max_uses    integer NOT NULL CHECK (max_uses > 0),
    uses        integer NOT NULL DEFAULT 0,
    created_by  text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL
);

-- Everything that governs collection, versioned as one document.
CREATE TABLE policies (
    version     bigint PRIMARY KEY,
    settings    jsonb NOT NULL,
    catalog     jsonb NOT NULL,
    backend     jsonb NOT NULL,
    note        text NOT NULL,
    created_by  text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- Events waiting for a worker. Bodies are sealed and exist only until parsed.
CREATE TABLE ingest_queue (
    id           uuid PRIMARY KEY,
    device_id    text NOT NULL REFERENCES devices ON DELETE CASCADE,
    body         bytea NOT NULL,
    attempts     integer NOT NULL DEFAULT 0,
    received_at  timestamptz NOT NULL DEFAULT now(),
    ready_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON ingest_queue (ready_at);

-- One prompt and its answer. No names, no OS accounts, no text.
CREATE TABLE interactions (
    id               uuid PRIMARY KEY,
    occurred_at      timestamptz NOT NULL,
    pseud            text NOT NULL REFERENCES people (pseud) ON UPDATE CASCADE ON DELETE CASCADE,
    team_id          integer REFERENCES teams ON DELETE SET NULL,
    device_id        text NOT NULL REFERENCES devices,
    service          text NOT NULL,
    model            text,
    channel          text NOT NULL,
    app              text,
    kind             text NOT NULL CHECK (kind IN ('chat', 'upload', 'metadata')),
    parse            text NOT NULL CHECK (parse IN ('mapped', 'heuristic', 'failed', 'none')),
    conversation_id  text,
    http_status      integer NOT NULL,
    duration_ms      bigint NOT NULL,
    tokens_in        bigint,
    tokens_out       bigint,
    prompt_chars     integer NOT NULL DEFAULT 0,
    context_chars    integer NOT NULL DEFAULT 0,
    response_chars   integer NOT NULL DEFAULT 0,
    topic            text,
    intent           text,
    language         text,
    -- 0 low, 1 medium, 2 high, 3 critical
    sensitivity      smallint NOT NULL DEFAULT 0,
    data_categories  text[] NOT NULL DEFAULT '{}',
    findings         jsonb NOT NULL DEFAULT '[]',
    files            jsonb NOT NULL DEFAULT '[]',
    redaction        jsonb NOT NULL DEFAULT '{}',
    -- Hits the backend found that the device had missed.
    edge_missed      integer NOT NULL DEFAULT 0,
    content_ref      text,
    content_hash     text,
    truncated        boolean NOT NULL DEFAULT false
);
CREATE INDEX ON interactions (occurred_at);
CREATE INDEX ON interactions (pseud, occurred_at);
CREATE INDEX ON interactions (team_id, occurred_at);
CREATE INDEX ON interactions (conversation_id, occurred_at);
CREATE INDEX ON interactions (occurred_at) WHERE content_ref IS NOT NULL;

CREATE TABLE alerts (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    interaction_id   uuid NOT NULL REFERENCES interactions ON DELETE CASCADE,
    conversation_id  text,
    pseud            text NOT NULL REFERENCES people (pseud) ON UPDATE CASCADE ON DELETE CASCADE,
    service          text NOT NULL,
    severity         smallint NOT NULL,
    categories       text[] NOT NULL,
    rules            text[] NOT NULL,
    status           text NOT NULL DEFAULT 'open'
                     CHECK (status IN ('open', 'investigating', 'resolved', 'false_positive')),
    occurrences      integer NOT NULL DEFAULT 1,
    first_seen_at    timestamptz NOT NULL,
    last_seen_at     timestamptz NOT NULL,
    handled_by       text,
    handled_at       timestamptz
);
CREATE INDEX ON alerts (status, severity DESC, last_seen_at DESC);
CREATE INDEX ON alerts (conversation_id);

-- De-identified totals that outlive the interactions they were counted from.
CREATE TABLE usage_daily (
    day           date NOT NULL,
    team_id       integer NOT NULL,
    service       text NOT NULL,
    channel       text NOT NULL,
    topic         text NOT NULL,
    interactions  integer NOT NULL,
    PRIMARY KEY (day, team_id, service, channel, topic)
);

CREATE TABLE users (
    id             uuid PRIMARY KEY,
    email          text NOT NULL UNIQUE,
    password_hash  text NOT NULL,
    role           text NOT NULL CHECK (role IN
                   ('executive', 'lead', 'enablement', 'security', 'platform', 'admin', 'auditor', 'employee')),
    -- The team a lead may see.
    team_id        integer REFERENCES teams ON DELETE SET NULL,
    -- Whose data the "My data" page shows.
    person_id      uuid REFERENCES people ON DELETE SET NULL,
    disabled       boolean NOT NULL DEFAULT false,
    created_at     timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE sessions (
    token_hash  text PRIMARY KEY,
    user_id     uuid NOT NULL REFERENCES users ON DELETE CASCADE,
    expires_at  timestamptz NOT NULL
);

-- Each entry authenticates the one before it with a key the database does not
-- hold, so editing or removing history is detectable even by a DBA.
CREATE TABLE audit_log (
    seq        bigint PRIMARY KEY,
    at         timestamptz NOT NULL,
    actor      text NOT NULL,
    action     text NOT NULL,
    target     text NOT NULL,
    reason     text,
    detail     jsonb NOT NULL,
    prev_hash  text NOT NULL,
    hash       text NOT NULL
);
CREATE INDEX ON audit_log (actor, action, at);

CREATE FUNCTION refuse_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'the audit log is append-only';
END $$;

CREATE TRIGGER audit_log_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION refuse_change();
