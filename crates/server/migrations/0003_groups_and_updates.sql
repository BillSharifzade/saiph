-- Which changes a device takes part in: the pilot group goes first.
ALTER TABLE devices ADD COLUMN stage text NOT NULL DEFAULT 'everyone'
    CHECK (stage IN ('pilot', 'early', 'everyone'));
ALTER TABLE enroll_tokens ADD COLUMN stage text NOT NULL DEFAULT 'everyone'
    CHECK (stage IN ('pilot', 'early', 'everyone'));
-- When the agent was last found stopped: {"since", "until"}.
ALTER TABLE devices ADD COLUMN last_stop jsonb;

-- How far an agent version was let through. No row: not at all.
CREATE TABLE rollouts (
    release     text PRIMARY KEY,
    version     text NOT NULL,
    stage       text NOT NULL CHECK (stage IN ('pilot', 'early', 'everyone')),
    changed_by  text NOT NULL,
    changed_at  timestamptz NOT NULL DEFAULT now()
);

-- Stopped by the agent. The service never received it.
ALTER TABLE interactions ADD COLUMN blocked boolean NOT NULL DEFAULT false;

-- People's judgement of single texts: was anything left in that should have
-- been removed? Null `missed` means nothing was.
CREATE TABLE redaction_checks (
    interaction_id  uuid PRIMARY KEY,
    missed          text,
    checked_by      text NOT NULL,
    checked_at      timestamptz NOT NULL DEFAULT now()
);
