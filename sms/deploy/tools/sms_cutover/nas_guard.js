// Run in mongosh against the exact private SMSF database, after fencing its producers.
const state = db.getSiblingDB(process.env.CUTOVER_NAS_DB);
if (state.schema.countDocuments({_id:"smsf",version:1}) !== 1 ||
    state.schema.countDocuments({_id:"centre", home:process.env.CUTOVER_HOME, gateway:process.env.CUTOVER_GW}) !== 1)
  throw new Error("not the provisioned SMSF database for this logical gateway");
const now = Date.now();
const report = {database: state.getName(), sampledAt: Math.floor(now/1000),
  registered: 0, openAttempts: state.centre_attempt.countDocuments({state: {$ne: "done"}}),
  pendingMO: 0, liveReplay: 0, unresolvedMT: 0, pendingIntents: 0};
state.ue_state.find({}, {registered:1, intent:1, mo:1, mt:1, recent:1}).forEach(u => {
  if (u.registered) report.registered++;
  if (u.intent) report.pendingIntents++;
  report.pendingMO += Object.keys(u.mo || {}).length;
  report.unresolvedMT += Object.keys(u.mt || {}).length;
  for (const bucket of Object.values(u.recent || {}))
    for (const r of Object.values(bucket.entries || {}))
      if (Number(r.expires) > now) report.liveReplay++;
});
print(JSON.stringify(report));
