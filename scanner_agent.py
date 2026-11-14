from datetime import datetime, timezone
from app.pki import load_cert, metadata
from app.audit import append_audit

class ScannerAgent:
    """Deterministic scanner. It reads only the app's registered sandbox certificate files."""
    def __init__(self, db_path): self.db_path = db_path

    def scan(self):
        import sqlite3
        con = sqlite3.connect(self.db_path); con.row_factory = sqlite3.Row
        certs = con.execute("SELECT * FROM certificates WHERE active=1").fetchall()
        con.execute("DELETE FROM findings")
        count = 0
        now = datetime.now(timezone.utc)
        for row in certs:
            try:
                cert = load_cert(row["path"]); m = metadata(cert)
                def add(code, severity, message):
                    nonlocal count
                    con.execute("INSERT INTO findings(certificate_id,code,severity,message,status) VALUES(?,?,?,?,?)",
                                (row["id"],code,severity,message,"open")); count += 1
                if m["days_remaining"] < 0: add("EXPIRED","critical","Certificate has expired")
                elif m["days_remaining"] <= 7: add("EXPIRING_7D","high",f"Certificate expires in {m['days_remaining']} days")
                elif m["days_remaining"] <= 14: add("EXPIRING_14D","medium",f"Certificate expires in {m['days_remaining']} days")
                elif m["days_remaining"] <= 30: add("EXPIRING_30D","low",f"Certificate expires in {m['days_remaining']} days")
                if m["key_bits"] and m["key_bits"] < 2048: add("WEAK_RSA","critical",f"RSA-{m['key_bits']} is below 2048 bits")
                if m["signature"].lower() in ("sha1","md5"): add("WEAK_SIGNATURE","critical",f"Weak signature hash: {m['signature']}")
                if row["hostname"] not in m["sans"]: add("HOSTNAME_MISMATCH","high","Expected hostname is absent from SANs")
                if m["self_signed"] and row["source"] != "sandbox-ca": add("UNEXPECTED_SELF_SIGNED","critical","Leaf certificate is self-signed instead of sandbox CA-issued")
                if row["revoked"]: add("REVOKED","critical","Certificate is marked revoked in sandbox registry")
            except Exception as e:
                add("CERT_READ_ERROR","critical",f"Certificate could not be parsed: {e}")
        con.commit(); con.close()
        append_audit(self.db_path,"preventive_scan",f"Scanner inspected {len(certs)} active certificates and recorded {count} findings")
        return {"certificates_scanned":len(certs),"findings":count}
