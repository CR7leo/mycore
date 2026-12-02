"""Negative ownership checks on disposable backups of a supplied legacy snapshot."""
import argparse
from contextlib import closing
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"tools/sms_cutover"))
import legacy


def run(source,site,root):
    def clone(name):
        path=root/(name+".db")
        legacy.snapshot(source,path,name,site)
        return closing(legacy.connect(path))
    with clone("control") as db:
        result=legacy.stage(db)
        assert result["parked"]==1, "expected one attributable, unsent MT in fixture"
        data=json.loads(db.execute("SELECT document FROM split_outbox").fetchone()[0])
    token=data["job"]["token"]
    with clone("ambiguous") as db:
        sub=dict(data["oldSubmission"],call_id="second-independent-submit")
        db.execute("INSERT INTO submission VALUES(:sender,:call_id,:cseq,:body,:result,:expires)",sub)
        assert legacy.stage(db)["parked"]==0
        assert db.execute("SELECT count(*) FROM job WHERE token=?",(token,)).fetchone()[0]==1
        db.execute("DELETE FROM submission WHERE call_id=?",(sub["call_id"],))
        assert legacy.stage(db)["parked"]==0, "re-staging reassigned a legacy-owned job"
    with clone("nas-transaction") as db:
        db.execute("INSERT INTO nas_delivery(token,supi,tid,attempt) VALUES(?,?,?,?)",
                   (token,"imsi-460880000000000",2,0))
        assert legacy.stage(db)["parked"]==0
        assert db.execute("SELECT tid,attempt FROM nas_delivery WHERE token=?",(token,)).fetchone()[:] == (2,0)
    print("PASS ambiguous submissions and allocated NAS TID retain the old owner across restaging")


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("snapshot",type=Path)
    parser.add_argument("site",type=Path)
    args=parser.parse_args()
    with TemporaryDirectory() as tmp:
        run(args.snapshot,json.loads(args.site.read_text()),Path(tmp))
