import hashlib, json, sqlite3
from datetime import datetime, timezone

def utcnow():
    return datetime.now(timezone.utc).isoformat()

def append_audit(db_path, action, details):
    con = sqlite3.connect(db_path)
    prev = con.execute("SELECT entry_hash FROM audit WHERE id=(SELECT MAX(id) FROM audit)").fetchone()
    prev_hash = prev[0] if prev else "GENESIS"
    ts = utcnow()
    payload = f"{ts}|{action}|{details}|{prev_hash}"
    digest = hashlib.sha256(payload.encode()).hexdigest()
    con.execute("INSERT INTO audit(timestamp,action,details,prev_hash,entry_hash) VALUES(?,?,?,?,?)",
                (ts, action, details, prev_hash, digest))
    con.commit()
    con.close()
    return digest

def verify_chain(db_path):
    con = sqlite3.connect(db_path)
    rows = con.execute("SELECT timestamp,action,details,prev_hash,entry_hash FROM audit ORDER BY id").fetchall()
    con.close()
    prev = "GENESIS"
    for ts, action, details, stored_prev, stored_hash in rows:
        expected = hashlib.sha256(f"{ts}|{action}|{details}|{prev}".encode()).hexdigest()
        if stored_prev != prev or stored_hash != expected:
            return {"valid": False, "checked": len(rows), "error_at": ts}
        prev = stored_hash
    return {"valid": True, "checked": len(rows), "error_at": None}
