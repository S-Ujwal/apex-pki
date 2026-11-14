import sqlite3
from app.audit import append_audit

WEIGHTS = {"critical":20,"high":10,"medium":5,"low":2}

class RiskAnalystAgent:
    """Scores only deterministic findings produced by ScannerAgent."""
    def __init__(self, db_path): self.db_path=db_path

    def report(self):
        con=sqlite3.connect(self.db_path); con.row_factory=sqlite3.Row
        rows=con.execute("""SELECT f.*,c.hostname FROM findings f JOIN certificates c
                            ON c.id=f.certificate_id WHERE f.status='open' AND c.active=1""").fetchall()
        counts={k:0 for k in WEIGHTS}; per_cert={}
        for r in rows:
            sev=r["severity"].lower(); counts[sev]=counts.get(sev,0)+1
            per_cert.setdefault(r["hostname"],[]).append(dict(r))
        penalty=sum(WEIGHTS.get(r["severity"].lower(),0) for r in rows)
        score=max(0,100-penalty)
        con.close()
        result={"health_score":score,"penalty":penalty,"severity_counts":counts,
                "open_findings":len(rows),"certificates_at_risk":len(per_cert),
                "certificates_healthy":max(0,self._active_count()-len(per_cert)),
                "by_certificate":per_cert,
                "formula":"100 - (20×critical + 10×high + 5×medium + 2×low), clamped to 0–100"}
        return result

    def _active_count(self):
        con=sqlite3.connect(self.db_path); n=con.execute("SELECT COUNT(*) FROM certificates WHERE active=1").fetchone()[0]; con.close(); return n
