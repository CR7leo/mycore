CREATE TABLE smsc_route (
 home text NOT NULL, subscriber jsonb NOT NULL, gateways text[] NOT NULL,
 PRIMARY KEY(home,subscriber)
);
CREATE TABLE smsc_message (
 id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
 home text NOT NULL, owner text NOT NULL, submission_key text,
 origin jsonb NOT NULL, recipient jsonb NOT NULL, sc jsonb NOT NULL,
 submission jsonb, mt text NOT NULL, routes text[] NOT NULL, return_routes text[] NOT NULL,
 accepted timestamptz NOT NULL, expires timestamptz NOT NULL, due timestamptz NOT NULL,
 state text NOT NULL DEFAULT 'queued', memory_full boolean NOT NULL DEFAULT false,
 report_prefix text NOT NULL DEFAULT '', parent text UNIQUE REFERENCES smsc_message(id),
 active text,
 UNIQUE(home,owner,origin,submission_key)
);
CREATE INDEX smsc_retry_recipient ON smsc_message(home,recipient) WHERE state='retry_pending';
CREATE INDEX smsc_expiry ON smsc_message(expires) WHERE state IN ('queued','retry_pending');
CREATE TABLE smsc_attempt (
 id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
 message text NOT NULL REFERENCES smsc_message(id), gateway text NOT NULL, domain text NOT NULL,
 started timestamptz NOT NULL DEFAULT clock_timestamp(), version bigint NOT NULL DEFAULT 1,
 lease timestamptz NOT NULL, txn text, sent_evidence boolean NOT NULL DEFAULT false
);
CREATE INDEX smsc_attempt_message ON smsc_attempt(message,started);
-- Compact, gateway-local work list. Never scan TPDU history to find ready work.
CREATE TABLE smsc_ready (
 home text NOT NULL, gateway text NOT NULL, due timestamptz NOT NULL,
 message text NOT NULL REFERENCES smsc_message(id), PRIMARY KEY(message,gateway)
);
CREATE INDEX smsc_ready_poll ON smsc_ready(home,gateway,due,message);
CREATE FUNCTION smsc_sync_ready() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 DELETE FROM smsc_ready WHERE message=NEW.id;
 IF NEW.state IN ('queued','retry_pending') AND NOT NEW.memory_full THEN
  INSERT INTO smsc_ready SELECT NEW.home,g,NEW.due,NEW.id FROM unnest(NEW.routes) g;
 ELSIF NEW.state IN ('in_flight','unknown') THEN
  INSERT INTO smsc_ready SELECT NEW.home,gateway,NEW.due,NEW.id FROM smsc_attempt WHERE id=NEW.active;
 END IF;
 RETURN NULL;
END $$;
CREATE TRIGGER smsc_ready_write AFTER INSERT OR UPDATE OF due,active,state,memory_full
 ON smsc_message FOR EACH ROW EXECUTE FUNCTION smsc_sync_ready();
CREATE TABLE smsc_event (
 seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, home text NOT NULL, gateway text NOT NULL,
 event_id text NOT NULL, attempt text NOT NULL REFERENCES smsc_attempt(id), body jsonb NOT NULL,
 UNIQUE(home,gateway,event_id)
);
CREATE INDEX smsc_event_attempt ON smsc_event(attempt,seq);
CREATE TABLE smsc_poll (
 home text NOT NULL, gateway text NOT NULL, claim_id text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
 attempt text REFERENCES smsc_attempt(id), lease timestamptz, version bigint, action text,
 PRIMARY KEY(home,gateway,claim_id)
);
CREATE INDEX smsc_poll_age ON smsc_poll USING brin(created_at);
CREATE TABLE smsc_presence (
 home text NOT NULL, gateway text NOT NULL, subscriber jsonb NOT NULL,
 version bigint NOT NULL, state text NOT NULL, valid_until timestamptz NOT NULL, body jsonb NOT NULL,
 PRIMARY KEY(home,gateway,subscriber)
);
CREATE TABLE smsc_presence_event (
 home text NOT NULL, gateway text NOT NULL, subscriber jsonb NOT NULL, version bigint NOT NULL,
 body jsonb NOT NULL, PRIMARY KEY(home,gateway,subscriber,version)
);
