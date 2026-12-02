local pdu={}
local function lv(s,pos)
    local n=s:byte(pos)
    if not n or pos+n>#s then return nil,pos end
    return s:sub(pos+1,pos+n),pos+n+1
end
-- RP-DATA (MS to network). The centre owns TP-SUBMIT interpretation.
function pdu.mo(s,sc)
    if s:byte(1)~=0 then return nil,97 end
    local origin,pos=lv(s,3)
    local centre;centre,pos=lv(s,pos)
    local tp;tp,pos=lv(s,pos)
    if origin~='' or not centre or not tp or #tp==0 or pos~=#s+1 then return nil,96 end
    local digits=sc:sub(2)
    if #digits%2==1 then digits=digits..'f' end
    local encoded=digits:gsub('(.)(.)',function(a,b) return string.char(tonumber(b..a,16)) end)
    if centre~=string.char(0x91)..encoded then return nil,1 end
    return tp
end
function pdu.error(ref,cause) return string.char(5,ref,1,cause) end
function pdu.report(s)
    local pos,cause=3,nil
    if s:byte(1)==4 then
        local field;field,pos=lv(s,pos)
        if not field or (#field~=1 and #field~=2) then return nil,false end
        cause=field:byte(1)%128
    end
    if pos<=#s then
        if s:byte(pos)~=0x41 then return nil,false end
        local field;field,pos=lv(s,pos+1)
        if not field or #field==0 then return nil,false end
    end
    return cause,pos==#s+1
end
return pdu
