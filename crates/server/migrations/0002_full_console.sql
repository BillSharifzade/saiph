-- `admin` now sees everything. `operator` is what it used to be: runs the
-- system without seeing usage, for companies that keep those duties apart.
ALTER TABLE users DROP CONSTRAINT users_role_check;
ALTER TABLE users ADD CONSTRAINT users_role_check CHECK (role IN
    ('admin', 'operator', 'security', 'auditor', 'executive', 'lead', 'enablement', 'platform', 'employee'));

-- Names and text open for a limited time, for a stated reason, in one session.
ALTER TABLE sessions ADD COLUMN access_reason text;
ALTER TABLE sessions ADD COLUMN access_until timestamptz;

-- Where alerts and summaries are sent. One row.
CREATE TABLE notify_settings (
    only_row        boolean PRIMARY KEY DEFAULT true CHECK (only_row),
    -- The address often contains a token, so it is sealed.
    webhook         bytea,
    emails          text[] NOT NULL DEFAULT '{}',
    -- Alerts from this severity up are sent at once; null sends none.
    alert_severity  smallint DEFAULT 3,
    weekly          boolean NOT NULL DEFAULT true,
    monthly         boolean NOT NULL DEFAULT true
);
INSERT INTO notify_settings DEFAULT VALUES;

CREATE TABLE outbox (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- Summaries use a name such as `week:2026-12-21`, so each is made once.
    name        text UNIQUE,
    subject     text NOT NULL,
    body        text NOT NULL,
    channel     text NOT NULL CHECK (channel IN ('webhook', 'email')),
    attempts    integer NOT NULL DEFAULT 0,
    error       text,
    created_at  timestamptz NOT NULL DEFAULT now(),
    ready_at    timestamptz NOT NULL DEFAULT now(),
    sent_at     timestamptz
);
CREATE INDEX ON outbox (ready_at) WHERE sent_at IS NULL;

-- Model answers by content, so repeated text is classified once.
CREATE TABLE classifications (
    content_hash  text PRIMARY KEY,
    result        jsonb NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now()
);
