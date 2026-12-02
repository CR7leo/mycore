-- One home and logical gateway per private transaction database.
local realm = 'ims.mnc088.mcc460.3gppnetwork.org'
return {
    home = '46088',
    dispatch_batch = 64,
    pending_mo_per_bucket = 1024,
    uri = 'sip:127.0.0.1:7060;transport=tcp',
    sc_number = '+12025550100',
    peers = {['127.0.0.2']=realm, ['127.0.0.3']=realm},
    subscribers = {
        ['+12025550101'] = {uri='sip:12025550101@'..realm, scscf='sip:127.0.0.2:6060;transport=tcp', mo=true, mt=true},
        ['+12025550102'] = {uri='sip:12025550102@'..realm, scscf='sip:127.0.0.3:6060;transport=tcp', mo=true, mt=true},
    }
}
