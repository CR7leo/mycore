CREATE TABLE gw_input (
 key text PRIMARY KEY, home text NOT NULL, number text NOT NULL, callid text NOT NULL,
 kind text NOT NULL, wire text NOT NULL, ref integer NOT NULL, reply text, centre_message text
);
CREATE TABLE gw_registration (
 home text NOT NULL, number text NOT NULL, version bigint NOT NULL, callid text NOT NULL,
 cseq bigint NOT NULL, registered boolean NOT NULL, until_at timestamptz NOT NULL,
 PRIMARY KEY(home,number)
);
-- One counter per hash bucket avoids a single hot lock at MO admission.
CREATE TABLE gw_mo_budget(bucket integer PRIMARY KEY,pending integer NOT NULL CHECK(pending>=0));
INSERT INTO gw_mo_budget SELECT n,0 FROM generate_series(0,63) n;
CREATE TABLE gw_http (
 id text PRIMARY KEY, home text NOT NULL, path text NOT NULL, payload jsonb NOT NULL,
 input_key text REFERENCES gw_input(key), due timestamptz NOT NULL DEFAULT now(),
 token uuid, done boolean NOT NULL DEFAULT false, error text
);
CREATE INDEX gw_http_due ON gw_http(home,(path='results'),due,id) WHERE NOT done;
CREATE TABLE gw_poll(slot text PRIMARY KEY, poll_id uuid NOT NULL DEFAULT gen_random_uuid());
CREATE TABLE gw_sip (
 callid text PRIMARY KEY, home text NOT NULL, number text NOT NULL, body text NOT NULL,
 reply_to text, message text, attempt text UNIQUE, version bigint, ref integer,
 deadline timestamptz NOT NULL, state text NOT NULL, due timestamptz NOT NULL DEFAULT now(),
 outcome text, cause integer, observed_at timestamptz
);
CREATE INDEX gw_sip_due ON gw_sip(home,due) WHERE state='ready' OR (reply_to IS NOT NULL AND state='sending');
CREATE TABLE gw_reference (
 home text NOT NULL, number text NOT NULL, ref integer NOT NULL, callid text NOT NULL,
 reusable_at timestamptz NOT NULL DEFAULT 'infinity', generation bigint NOT NULL DEFAULT 1,
 PRIMARY KEY(home,number,ref)
);

CREATE FUNCTION gw_address(num text) RETURNS jsonb LANGUAGE sql IMMUTABLE AS $$
 SELECT jsonb_build_object('digits',substr(num,2),'ton',1,'npi',1)
$$;
CREATE FUNCTION gw_mo_reply(k text, data text) RETURNS void LANGUAGE sql AS $$
 INSERT INTO gw_sip(callid,home,number,body,reply_to,deadline,state)
 SELECT 'mo-'||key,home,number,data,callid,now()+interval '3 minutes','ready' FROM gw_input WHERE key=k
 ON CONFLICT(callid) DO UPDATE SET state='ready',due=now(),deadline=excluded.deadline
 WHERE gw_sip.state='done' OR gw_sip.deadline<=now()
$$;

CREATE FUNCTION gw_event(job gw_sip, stage text, ts timestamptz, why text DEFAULT NULL, rp_cause integer DEFAULT NULL)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE eid text:=job.attempt||'.'||job.version||'.'||stage;
BEGIN
 INSERT INTO gw_http(id,home,path,payload) VALUES(eid,job.home,'results',
 jsonb_strip_nulls(jsonb_build_object('messageId',job.message,'attemptId',job.attempt,'version',job.version,
 'eventId',eid,'transactionId',job.attempt,'domain','ims','stage',stage,'occurredAt',ts,'reason',why,'cause',rp_cause)))
 ON CONFLICT DO NOTHING;
END $$;

CREATE FUNCTION gw_rp(h text,num text,rp integer,link text,err integer) RETURNS integer LANGUAGE plpgsql AS $$
DECLARE j gw_sip; stage text:=CASE WHEN err IS NULL THEN 'rp_ack' ELSE 'rp_error' END;
BEGIN
 IF link IS NULL THEN
  SELECT callid INTO link FROM gw_reference WHERE home=h AND number=num AND ref=rp AND generation=1;
 END IF;
 SELECT * INTO j FROM gw_sip WHERE callid=link AND home=h AND number=num AND ref=rp AND attempt IS NOT NULL FOR UPDATE;
 IF NOT FOUND OR j.state NOT IN ('sending','done') THEN RETURN 488; END IF;
 IF j.outcome IS NOT NULL THEN
  RETURN CASE WHEN j.outcome=stage AND j.cause IS NOT DISTINCT FROM err THEN 202 ELSE 488 END;
 END IF;
 UPDATE gw_sip SET state='done',outcome=stage,cause=err,observed_at=now() WHERE callid=link;
 PERFORM gw_event(j,stage,now(),NULL,err);
 UPDATE gw_reference SET reusable_at=now()+interval '3 minutes' WHERE home=h AND number=num AND ref=rp AND callid=link;
 RETURN 202;
END $$;

CREATE FUNCTION gw_take(h text) RETURNS SETOF gw_sip LANGUAGE sql AS $$
 WITH candidate AS (SELECT callid FROM gw_sip WHERE home=h AND due<=statement_timestamp()
 AND deadline>statement_timestamp() AND (state='ready' OR (reply_to IS NOT NULL AND state='sending'))
 ORDER BY due,callid LIMIT 1 FOR UPDATE SKIP LOCKED)
 UPDATE gw_sip j SET state='sending',due=clock_timestamp()+interval '35 seconds' FROM candidate c
 WHERE j.callid=c.callid RETURNING j.*
$$;

CREATE FUNCTION gw_transport(cid text,stage text) RETURNS integer LANGUAGE plpgsql AS $$
DECLARE j gw_sip;
BEGIN
 SELECT * INTO j FROM gw_sip WHERE callid=cid FOR UPDATE;
 IF NOT FOUND THEN RETURN 0; END IF;
 IF j.attempt IS NULL THEN
  IF stage='sip_2xx' THEN UPDATE gw_sip SET state='done' WHERE callid=cid; END IF;
 ELSE
  PERFORM gw_event(j,stage,now(),CASE WHEN stage='unknown' THEN 'transport_failure' END);
 END IF;
 RETURN 1;
END $$;

CREATE FUNCTION gw_unsent(cid text) RETURNS integer LANGUAGE plpgsql AS $$
DECLARE j gw_sip;
BEGIN
 UPDATE gw_sip SET state='done',outcome='not_sent',observed_at=now()
 WHERE callid=cid AND outcome IS NULL RETURNING * INTO j;
 IF FOUND AND j.attempt IS NOT NULL THEN
  PERFORM gw_event(j,'not_sent',now(),'unreachable');
  UPDATE gw_reference SET reusable_at=now() WHERE callid=cid AND home=j.home AND number=j.number AND ref=j.ref;
 END IF;
 RETURN 1;
END $$;
