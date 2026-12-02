-- One SIP transaction persists its replay key and HTTPS work atomically.
CREATE OR REPLACE FUNCTION gw_ingress(h text,num text,cid text,seq bigint,kind text,wire_body text,
 rp integer,sc text,tp text,local_error text,lifetime integer,bucket_limit integer) RETURNS integer LANGUAGE plpgsql AS $$
DECLARE k text; old gw_input; reg gw_registration; fresh boolean; payload jsonb; until_at timestamptz;
BEGIN
 k:=encode(sha256(convert_to(jsonb_build_array(h,num,cid,seq,CASE WHEN kind='registration' THEN 'REGISTER' ELSE 'MESSAGE' END)::text,'UTF8')),'hex');
 INSERT INTO gw_input(key,home,number,callid,kind,wire,ref,reply,cseq)
 VALUES(k,h,num,cid,kind,wire_body,rp,local_error,seq) ON CONFLICT DO NOTHING;
 fresh:=FOUND;
 IF fresh AND kind='submit' AND NOT (SELECT accept_mo FROM gw_admission WHERE singleton) THEN
  DELETE FROM gw_input WHERE key=k;
  RETURN 503;
 END IF;
 IF NOT fresh THEN
  SELECT * INTO STRICT old FROM gw_input WHERE key=k;
  IF old.wire<>wire_body THEN RETURN 400; END IF;
  IF old.reply IS NOT NULL THEN PERFORM gw_mo_reply(k,old.reply); END IF;
 ELSIF local_error IS NOT NULL THEN
  PERFORM gw_mo_reply(k,local_error);
 ELSIF kind='submit' THEN
  UPDATE gw_mo_budget SET pending=pending+1 WHERE bucket=get_byte(decode(k,'hex'),0)%64 AND pending<bucket_limit;
  IF NOT FOUND THEN
   DELETE FROM gw_input WHERE key=k;
   RETURN 503;
  END IF;
  payload:=jsonb_build_object('submissionKey',k,'sender',gw_address(num),'scAddress',gw_address(sc),'submitTpdu',tp);
  INSERT INTO gw_http(id,home,path,payload,input_key) VALUES(k,h,'submissions',payload,k);
 ELSE
  until_at:=now()+make_interval(secs=>lifetime);
  INSERT INTO gw_registration AS current VALUES(h,num,1,cid,seq,lifetime>0,until_at)
  ON CONFLICT(home,number) DO UPDATE SET version=current.version+1,
   callid=CASE WHEN kind='memory' THEN current.callid ELSE excluded.callid END,
   cseq=CASE WHEN kind='memory' THEN current.cseq ELSE excluded.cseq END,
   registered=CASE WHEN kind='memory' THEN current.registered ELSE excluded.registered END,
   until_at=CASE WHEN kind='memory' THEN current.until_at ELSE excluded.until_at END
  WHERE kind='memory' OR current.callid<>cid OR current.cseq<seq RETURNING * INTO reg;
  IF FOUND THEN
   payload:=jsonb_build_object('subscriber',gw_address(num),'domain','ims','version',reg.version,
    'state',CASE WHEN reg.registered THEN 'registered' ELSE 'deregistered' END,
    'reason',CASE WHEN kind='memory' THEN 'memory_available' WHEN lifetime=0 THEN 'deregistration' ELSE 'registration' END,
    'validUntil',CASE WHEN NOT reg.registered THEN now()+interval '1 day' ELSE reg.until_at END);
   INSERT INTO gw_http(id,home,path,payload,input_key) VALUES(k,h,'reachability',payload,k);
  END IF;
 END IF;
 RETURN CASE WHEN kind='registration' THEN 200 ELSE 202 END;
END $$;
