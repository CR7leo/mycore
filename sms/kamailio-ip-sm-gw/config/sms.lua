local site = dofile('/etc/kamailio/ims-sms/site.lua')
local pdu = dofile('/etc/kamailio/ims-sms/pdu.lua')
local function hex(data)
    return (data:gsub('.', function(c) return string.format('%02x', c:byte()) end))
end
local function bytes(s)
    return (s:gsub('..',function(c) return string.char(tonumber(c,16)) end))
end
-- Encode external strings as octets: SQL structure is entirely static.
local function arg(s)
    if s == nil then return 'NULL' end
    return "convert_from(decode('" .. hex(s) .. "','hex'),'UTF8')"
end
local function query(q, columns)
    if KSR.sqlops.sql_query('gw',q,'result') < 0 then error('gateway database unavailable') end
    local row
    if (KSR.pv.get('$dbr(result=>rows)') or 0)>0 then
        row={}
        for i,name in ipairs(columns) do row[name]=KSR.pv.get('$dbr(result=>[0,'..(i-1)..'])') end
    end
    KSR.sqlops.sql_result_free('result')
    return row
end
local function invoke(name,args)
    return tonumber(query('SELECT '..name..'('..table.concat(args,',')..')',{'code'}).code)
end
local function get(field) return KSR.pv.get(field) end
local aliases={}
assert(site.home:match('^%d%d%d%d%d%d?$'))
assert(site.dispatch_batch>=1 and site.dispatch_batch<=1024 and site.dispatch_batch==math.floor(site.dispatch_batch))
assert(site.pending_mo_per_bucket>=1 and site.pending_mo_per_bucket<=1000000 and site.pending_mo_per_bucket==math.floor(site.pending_mo_per_bucket))
assert(site.uri:match('^sip:[%w.-]+:%d+;transport=tcp$'))
assert(site.sc_number:match('^%+[1-9]%d*$'))
for num,s in pairs(site.subscribers) do
    local user,realm=s.uri:match('^sip:([%w+_.-]+)@([%w.-]+)$')
    assert(user and s.scscf:match('^sip:[%w.-]+:%d+;transport=tcp$') and num:match('^%+[1-9]%d*$'))
    aliases[realm]=aliases[realm] or {}
    for _,uri in ipairs({s.uri,'tel:'..num,'tel:'..num:sub(2)}) do
        assert(not aliases[realm][uri]); aliases[realm][uri]=num
    end
end
local function resolve(realm,value)
    local number
    for part in (value or ''):gmatch('[^,]+') do
        local uri=part:match('<([^<>]+)>') or part:match('^%s*(%S+)%s*$')
        uri=uri and uri:match('^([^;]+)')
        local match=uri and (aliases[realm] or {})[uri]
        if not match or (number and number~=match) then return nil end
        number=match
    end
    return number
end
local function receive()
    local realm=site.peers[get('$si')]
    if not realm or get('$proto')~='tcp' then return 403 end
    local method=get('$rm')
    if method=='OPTIONS' then return 200 end
    if method~='REGISTER' and method~='MESSAGE' then return 405 end
    local call,cseq=get('$ci'),tostring(get('$cs') or '')
    if not call or #call>255 or not call:match('^[!-~]+$') or not cseq:match('^%d+$') or tonumber(cseq)>2147483647 then return 400 end
    local registering=method=='REGISTER'
    local identity
    if registering then identity=get('$tu') else identity=get('$hdr(P-Asserted-Identity)') end
    local num=resolve(realm,identity)
    if not num then return 403 end
    local s=site.subscribers[num]
    local args={arg(site.home),arg(num),arg(call),cseq}
    local kind,wire,ref,tp,negative,lifetime
    if registering then
        if not s.mt then return 403 end
        local exp=get('$hdr(Expires)') or ''
        if not exp:match('^%d+$') or tonumber(exp)>2147483647 then return 400 end
        kind,wire,ref,lifetime='registration',exp,0,tonumber(exp)
    else
        local media=(get('$hdr(Content-Type)') or ''):lower():match('^([^;%s]+)')
        if media~='application/vnd.3gpp.sms' or (get('$hdr(Content-Transfer-Encoding)') or 'binary'):lower()~='binary' then return 415 end
        local body=get('$rb')
        if not body or #body<2 or #body>255 then return 400 end
        wire,ref=hex(body),body:byte(2)
        local mt=body:byte(1)
        if mt==2 or mt==4 then
            if not s.mt then return 403 end
            local cause,ok=pdu.report(body)
            if not ok then return 400 end
            return invoke('gw_rp',{arg(site.home),arg(num),tostring(ref),arg(get('$hdr(In-Reply-To)')),cause and tostring(cause) or 'NULL'})
        elseif mt==6 and #body==2 then
            if not s.mt then return 403 end
            kind,lifetime='memory',180
        else
            if not s.mo then return 403 end
            kind='submit'
            local raw,cause=pdu.mo(body,site.sc_number)
            if raw then tp=hex(raw) else negative=hex(pdu.error(ref,cause)) end
        end
    end
    for _,v in ipairs({arg(kind),arg(wire),tostring(ref),arg(site.sc_number),arg(tp),arg(negative),tostring(lifetime or 0),tostring(site.pending_mo_per_bucket)}) do args[#args+1]=v end
    return invoke('gw_ingress',args)
end
local reasons={[200]='OK',[202]='Accepted',[400]='Bad Request',[403]='Forbidden',[405]='Method Not Allowed',
    [415]='Unsupported Media Type',[488]='Not Acceptable Here',[503]='Service Unavailable'}
function sms_receive()
    local ok,code=pcall(receive)
    if not ok then KSR.err('IP-SM-GW ingress failed\n');code=503 end
    KSR.tm.t_reply(code,reasons[code]);return 1
end
local function send(j)
    local s=site.subscribers[j.number]
    if not s or (not j.reply and not s.mt) then
        -- Local routing changed after acceptance. This instance has not submitted the UAC request.
        invoke('gw_unsent',{arg(j.callid)});return
    end
    local hdr='Content-Type: application/vnd.3gpp.sms\r\nContent-Transfer-Encoding: binary\r\n'
        ..'P-Asserted-Identity: <'..site.uri..'>\r\nP-Called-Party-ID: <'..s.uri..'>\r\n'
    if j.reply then hdr=hdr..'In-Reply-To: '..j.reply..'\r\nRequest-Disposition: fork,parallel\r\n'
    else hdr=hdr..'Request-Disposition: no-fork\r\nAccept-Contact: *;+g.3gpp.smsip;require;explicit\r\n' end
    for k,v in pairs({method='MESSAGE',ruri=s.uri,turi=s.uri,furi=site.uri,ouri=s.scscf,hdrs=hdr,body=bytes(j.body),callid=j.callid}) do
        KSR.pv.sets('$uac_req('..k..')',v)
    end
    if not j.reply and os.time()>=tonumber(j.deadline) then
        invoke('gw_unsent',{arg(j.callid)});return
    end
    KSR.pv.seti('$uac_req(evroute)',1)
    local sent=KSR.uac.uac_req_send()>=0
    invoke('gw_transport',{arg(j.callid),arg(sent and 'dispatched' or 'unknown')})
end
function sms_dispatch()
    for _=1,site.dispatch_batch do
        local j=query('SELECT callid,number,body,reply_to,floor(extract(epoch from deadline))::text FROM gw_take('..arg(site.home)..')',{'callid','number','body','reply','deadline'})
        if not j then break end
        send(j)
    end
    return 1
end
function sms_sip_reply()
    local code=tonumber(get('$uac_req(evcode)') or 0)
    if code>=200 then invoke('gw_transport',{arg(get('$ci')),arg(code<300 and 'sip_2xx' or 'unknown')}) end
    return 1
end
