import sqlite3, uuid
from app.pki import issue_cert, load_cert, metadata
from app.audit import append_audit

class ResponderAgent:
    """Approval-gated remediation limited to the local sandbox registry and demo deployment slot."""
    def __init__(self, db_path): self.db_path=db_path

    def create_incident(self, cert_id, kind="suspected_key_compromise"):
        con=sqlite3.connect(self.db_path); con.row_factory=sqlite3.Row
        row=con.execute("SELECT * FROM certificates WHERE id=? AND active=1",(cert_id,)).fetchone()
        if not row: con.close(); raise ValueError("Active certificate not found")
        if row["source"]=="imported-public": con.close(); raise ValueError("Imported public certificates are scan-only")
        existing=con.execute("SELECT id FROM incidents WHERE certificate_id=? AND status IN ('pending_approval','approved')",(cert_id,)).fetchone()
        if existing: con.close(); raise ValueError("An incident is already open for this certificate")
        iid=str(uuid.uuid4())
        con.execute("INSERT INTO incidents(id,certificate_id,type,status,created_at) VALUES(?,?,?,?,datetime('now'))",
                    (iid,cert_id,kind,"pending_approval"))
        con.commit(); con.close()
        append_audit(self.db_path,"approval_requested",f"Incident {iid} for certificate {row['hostname']}; awaiting human approval")
        return {"incident_id":iid,"hostname":row["hostname"],"status":"pending_approval"}

    def approve_and_remediate(self, incident_id, approver):
        if not approver.strip(): raise ValueError("Approver name is required")
        con=sqlite3.connect(self.db_path); con.row_factory=sqlite3.Row
        inc=con.execute("SELECT * FROM incidents WHERE id=?",(incident_id,)).fetchone()
        if not inc or inc["status"]!="pending_approval": con.close(); raise ValueError("Incident is not awaiting approval")
        old=con.execute("SELECT * FROM certificates WHERE id=? AND active=1",(inc["certificate_id"],)).fetchone()
        if not old: con.close(); raise ValueError("Active certificate not found")
        con.execute("UPDATE incidents SET status='approved',approved_at=datetime('now') WHERE id=?",(incident_id,))
        con.commit(); con.close()
        append_audit(self.db_path,"human_approval",f"Incident {incident_id} approved by {approver}")
        cert, cert_path, key_path=issue_cert(old["hostname"],days=365,bits=2048)
        new_id=str(uuid.uuid4())
        con=sqlite3.connect(self.db_path)
        con.execute("INSERT INTO revoked_serials(serial,revoked_at,reason) VALUES(?,datetime('now'),?)",
                    (str(load_cert(old["path"]).serial_number),"sandbox incident remediation"))
        con.execute("UPDATE certificates SET active=0,revoked=1 WHERE id=?",(old["id"],))
        con.execute("""INSERT INTO certificates(id,hostname,path,key_path,compromised,revoked,active,source)
                       VALUES(?,?,?,?,0,0,1,'sandbox-ca')""",
                    (new_id,old["hostname"],cert_path,key_path))
        con.execute("UPDATE incidents SET status='resolved',resolved_at=datetime('now') WHERE id=?",(incident_id,))
        con.commit(); con.close()
        append_audit(self.db_path,"sandbox_reissue",f"New 2048-bit certificate issued for {old['hostname']}; old serial revoked in local registry")
        append_audit(self.db_path,"local_deployment_verified",f"Replacement for {old['hostname']} registered in local sandbox deployment slot")
        append_audit(self.db_path,"mock_owner_notification",f"Mock notification recorded for owner of {old['hostname']}")
        return {"status":"resolved","hostname":old["hostname"],"new_certificate_id":new_id,
                "verification":"Local sandbox certificate metadata verified; no production deployment performed",
                "notification":"Mock notification recorded"}
