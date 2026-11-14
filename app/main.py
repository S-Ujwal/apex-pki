import sqlite3, uuid, json, os, urllib.request, urllib.error, subprocess
from pathlib import Path
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from app.pki import ensure_ca, issue_cert, metadata, load_cert, DATA, CERTS
from app.audit import append_audit, verify_chain
from app.scanner_agent import ScannerAgent
from app.risk_analyst_agent import RiskAnalystAgent
from app.responder_agent import ResponderAgent
from app.live_certbot import live_config, renew_and_verify, LiveIntegrationError
import hmac, base64, secrets

DB=DATA/"ps2_pki.sqlite3"
app=FastAPI(title="PS2 PKI Agent Security Sandbox", version="1.0")

@app.middleware("http")
async def production_login(request: Request, call_next):
    # Render deployment is private-by-login. Set APP_USERNAME and APP_PASSWORD as secrets.
    if os.getenv("APP_ENV") == "production" and request.url.path != "/health":
        username = os.getenv("APP_USERNAME", "")
        password = os.getenv("APP_PASSWORD", "")
        auth = request.headers.get("authorization", "")
        valid = False
        if auth.startswith("Basic ") and username and password:
            try:
                decoded = base64.b64decode(auth[6:]).decode("utf-8")
                supplied_user, supplied_pass = decoded.split(":", 1)
                valid = secrets.compare_digest(supplied_user, username) and secrets.compare_digest(supplied_pass, password)
            except Exception:
                valid = False
        if not valid:
            from fastapi.responses import Response
            return Response("Authentication required", status_code=401,
                            headers={"WWW-Authenticate": 'Basic realm="PKI Console"'})
    return await call_next(request)

@app.get("/health")
def health():
    return {"status": "ok"}
from app.dev_studio import router as developer_studio_router
app.include_router(developer_studio_router)
app.mount("/static",StaticFiles(directory=str(Path(__file__).parent/"static")),name="static")

def db():
    con=sqlite3.connect(DB); con.row_factory=sqlite3.Row; return con

def init():
    ensure_ca(); DATA.mkdir(exist_ok=True); CERTS.mkdir(exist_ok=True)
    con=db()
    con.executescript("""
    CREATE TABLE IF NOT EXISTS certificates(
      id TEXT PRIMARY KEY, hostname TEXT, path TEXT, key_path TEXT,
      compromised INTEGER DEFAULT 0, revoked INTEGER DEFAULT 0,
      active INTEGER DEFAULT 1, source TEXT);
    CREATE TABLE IF NOT EXISTS findings(
      id INTEGER PRIMARY KEY AUTOINCREMENT, certificate_id TEXT, code TEXT,
      severity TEXT, message TEXT, status TEXT DEFAULT 'open');
    CREATE TABLE IF NOT EXISTS incidents(
      id TEXT PRIMARY KEY, certificate_id TEXT, type TEXT, status TEXT,
      created_at TEXT, approved_at TEXT, resolved_at TEXT, error TEXT,
      mode TEXT DEFAULT 'sandbox', target_name TEXT);
    CREATE TABLE IF NOT EXISTS revoked_serials(serial TEXT, revoked_at TEXT, reason TEXT);
    CREATE TABLE IF NOT EXISTS ct_feed(id TEXT PRIMARY KEY, hostname TEXT, issuer TEXT, authorized INTEGER);
    CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT,
      action TEXT, details TEXT, prev_hash TEXT, entry_hash TEXT);
    """)
    count=con.execute("SELECT COUNT(*) FROM certificates").fetchone()[0]
    if count==0:
        samples=[]
        for i in range(1,31):
            host=f"service-{i:02d}.demo.local"
            days=5 if i in (1,5,12) else (365 if i not in (4,19) else 0)
            bits=1024 if i in (2,14) else 2048
            mismatch=i in (3,16)
            expired=i in (4,19)
            cert,cp,kp=issue_cert(host,days=days,bits=bits,mismatch=mismatch,expired=expired)
            cid=str(uuid.uuid4())
            con.execute("INSERT INTO certificates(id,hostname,path,key_path,active,source) VALUES(?,?,?,?,1,'sandbox-ca')",
                        (cid,host,cp,kp))
            if i in (1,2,3,4,5,12,14,16,19): samples.append((host,"PS2 Local Sandbox Root CA",1))
        con.execute("INSERT INTO ct_feed(id,hostname,issuer,authorized) VALUES(?,?,?,?)",
                    (str(uuid.uuid4()),"service-01.demo.local","PS2 Local Sandbox Root CA",1))
        con.execute("INSERT INTO ct_feed(id,hostname,issuer,authorized) VALUES(?,?,?,?)",
                    (str(uuid.uuid4()),"rogue.demo.local","Unexpected Demo Issuer",0))
        con.commit()
        append_audit(DB,"sandbox_initialized","Created local sandbox CA, 30 demo certificates and mock CT feed")
    # Backward-compatible schema migration for existing local databases.
    incident_cols = {r[1] for r in con.execute("PRAGMA table_info(incidents)").fetchall()}
    if "mode" not in incident_cols: con.execute("ALTER TABLE incidents ADD COLUMN mode TEXT DEFAULT 'sandbox'")
    if "target_name" not in incident_cols: con.execute("ALTER TABLE incidents ADD COLUMN target_name TEXT")
    con.commit(); con.close()

@app.on_event("startup")
def startup():
    init()

@app.get("/",response_class=HTMLResponse)
def home():
    return (Path(__file__).parent/"static"/"index.html").read_text(encoding="utf-8")

@app.get("/api/overview")
def overview():
    con=db()
    certs=con.execute("SELECT * FROM certificates WHERE active=1 ORDER BY hostname").fetchall()
    findings=con.execute("""SELECT f.*,c.hostname FROM findings f JOIN certificates c ON c.id=f.certificate_id
                            WHERE f.status='open' AND c.active=1 ORDER BY
                            CASE f.severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END""").fetchall()
    incidents=con.execute("SELECT i.*,COALESCE(i.target_name,c.hostname) AS hostname FROM incidents i LEFT JOIN certificates c ON c.id=i.certificate_id ORDER BY i.created_at DESC").fetchall()
    cert_list=[]
    for c in certs:
        try: m=metadata(load_cert(c["path"]))
        except Exception: m={}
        cert_list.append({"id":c["id"],"hostname":c["hostname"],"source":c["source"],"revoked":c["revoked"],**m})
    con.close()
    return {"certificates":cert_list,"findings":[dict(x) for x in findings],
            "incidents":[dict(x) for x in incidents],
            "risk":RiskAnalystAgent(DB).report(),"audit_integrity":verify_chain(DB)}

@app.post("/api/scan")
def scan():
    try: return ScannerAgent(DB).scan()
    except Exception as e: raise HTTPException(500,str(e))

class ChatRequest(BaseModel):
    message: str
    finding_id: int | None = None

@app.post("/api/chat")
def chat(req: ChatRequest):
    """Explain a real sandbox finding with Ollama; this endpoint never performs remediation."""
    message = req.message.strip()
    if not message or len(message) > 2000:
        raise HTTPException(400, "Message must contain 1–2000 characters")

    # Read the latest persisted scanner state on every chat request. The chat never
    # invents findings and never performs remediation.
    con = db()
    latest_findings = con.execute("""SELECT f.id, f.code, f.severity, f.message, f.status,
        c.hostname, c.source FROM findings f JOIN certificates c ON c.id=f.certificate_id
        WHERE f.status='open' AND c.active=1 ORDER BY
        CASE f.severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END
        LIMIT 15""").fetchall()
    cert_rows = con.execute("SELECT hostname,source,revoked FROM certificates WHERE active=1 ORDER BY hostname").fetchall()
    incident_rows = con.execute("""SELECT c.hostname,i.type,i.status,i.created_at FROM incidents i
        JOIN certificates c ON c.id=i.certificate_id ORDER BY i.created_at DESC LIMIT 8""").fetchall()
    selected = None
    if req.finding_id is not None:
        selected = con.execute("""SELECT f.id,f.code,f.severity,f.message,f.status,
            c.id AS certificate_id,c.hostname,c.source,c.path,c.revoked
            FROM findings f JOIN certificates c ON c.id=f.certificate_id
            WHERE f.id=? AND c.active=1""", (req.finding_id,)).fetchone()
        if not selected:
            con.close()
            raise HTTPException(404, "Finding not found. Refresh the dashboard and select it again.")
        try:
            selected_meta = metadata(load_cert(selected["path"]))
        except Exception:
            selected_meta = {"error": "Certificate metadata could not be read"}
    else:
        selected_meta = None
    con.close()

    risk = RiskAnalystAgent(DB).report()
    live_status = live_config()
    snapshot = {
        "data_source": "current local application database and certificate files",
        "active_certificates": len(cert_rows),
        "risk_summary": {k: risk[k] for k in ("health_score", "open_findings", "certificates_at_risk", "severity_counts")},
        "open_findings": [dict(r) for r in latest_findings],
        "recent_incidents": [dict(r) for r in incident_rows],
        "selected_finding": ({**{k: selected[k] for k in ("id","code","severity","message","status","hostname","source","revoked")},
                              "certificate_metadata": selected_meta} if selected else None),
        "live_correction": live_status
    }

    provider = os.getenv("AI_PROVIDER", "gemini").lower()
    if provider == "gemini":
        api_key = os.getenv("GEMINI_API_KEY", "")
        model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
        if not api_key:
            raise HTTPException(503, "Gemini is not configured. Add GEMINI_API_KEY in the hosting environment.")
        prompt = system_prompt + "\n\nUSER QUESTION:\n" + message
        payload = json.dumps({"contents":[{"parts":[{"text":prompt}]}],
                              "generationConfig":{"temperature":0.2,"maxOutputTokens":220}}).encode("utf-8")
        request = urllib.request.Request(
            f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}",
            data=payload, headers={"Content-Type":"application/json"}, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=45) as response:
                result=json.loads(response.read().decode("utf-8"))
            answer="".join(x.get("text","") for x in result.get("candidates",[{}])[0].get("content",{}).get("parts",[])).strip()
            if not answer: raise ValueError("Gemini returned an empty response")
            return {"answer":answer,"model":model,"finding_id":req.finding_id,"context_source":"current application database"}
        except urllib.error.HTTPError as exc:
            raise HTTPException(502, "Gemini API error: " + exc.read().decode("utf-8","replace")[:500])
        except Exception as exc:
            raise HTTPException(502, "Could not reach Gemini: " + str(exc))
    model = os.getenv("OLLAMA_MODEL", "llama3.2:3b")
    ollama_url = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
    system_prompt = (
        "You are a concise PKI operations assistant. Use ONLY the CURRENT APPLICATION DATA below; "
        "it is the latest state currently stored by this app, not an external internet feed. "
        "If asked about a certificate or finding, use its actual hostname, evidence and status. "
        "Never claim to have accessed external/live production systems. If information is absent, say so. "
        "Never claim remediation is complete unless the incident data says resolved. "
        "Never perform, authorize, or imply that you performed a change. Human approval is required. "
        "For production/live correction, state that the production provider integration is not configured "
        "and no live changes can currently be made. Imported public certificates are scan-only. "
        "Keep replies to at most 3 short bullets or 60 words. Avoid generic troubleshooting advice and filler. "
        "Preferred format when relevant: Problem; Risk; Recommended fix; Status.\n\n"
        "CURRENT APPLICATION DATA (JSON):\n" + json.dumps(snapshot, default=str)
    )
    payload = json.dumps({
        "model": model,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": message}
        ],
        "stream": False,
        "options": {"temperature": 0.2, "num_predict": 180}
    }).encode("utf-8")
    request = urllib.request.Request(
        ollama_url + "/api/chat", data=payload,
        headers={"Content-Type": "application/json"}, method="POST"
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            result = json.loads(response.read().decode("utf-8"))
        answer = result.get("message", {}).get("content", "").strip()
        if not answer:
            raise ValueError("Ollama returned an empty response")
        return {"answer": answer, "model": model, "finding_id": req.finding_id,
                "context_source": "current application database"}
    except urllib.error.URLError as exc:
        raise HTTPException(503, "Cannot reach Ollama. Start Ollama and check that the configured model is installed. Details: " + str(exc.reason))
    except TimeoutError:
        raise HTTPException(504, "Ollama timed out. Try a smaller model or shorter question.")
    except (ValueError, json.JSONDecodeError) as exc:
        raise HTTPException(502, "Could not read Ollama's response: " + str(exc))

@app.get("/api/remediation-capabilities")
def remediation_capabilities():
    """Report supported remediation targets; production stays blocked without a provider adapter."""
    return {"sandbox": {"available": True, "approval_required": True}, "live": live_config()}

class IncidentRequest(BaseModel):
    certificate_id:str
    kind:str="suspected_key_compromise"
class ApprovalRequest(BaseModel):
    approver:str
    approval_token:str|None=None
    confirmation:str|None=None

@app.post("/api/incidents")
def create_incident(req:IncidentRequest):
    try: return ResponderAgent(DB).create_incident(req.certificate_id,req.kind)
    except ValueError as e: raise HTTPException(400,str(e))


@app.post("/api/findings/{finding_id}/remediate")
def request_finding_remediation(finding_id: int):
    """Create an approval-gated sandbox replacement request for a finding."""
    con=db()
    row=con.execute("""SELECT f.certificate_id, f.code, f.status, c.source, c.hostname
                       FROM findings f JOIN certificates c ON c.id=f.certificate_id
                       WHERE f.id=? AND c.active=1""",(finding_id,)).fetchone()
    con.close()
    if not row:
        raise HTTPException(404,"Finding not found or certificate is no longer active")
    if row["status"] != "open":
        raise HTTPException(400,"This finding is no longer open")
    try:
        result=ResponderAgent(DB).create_incident(
            row["certificate_id"], kind="finding_remediation:"+row["code"])
        result["finding_code"]=row["code"]
        return result
    except ValueError as e:
        raise HTTPException(400,str(e))

@app.post("/api/live/incidents")
def create_live_incident(payload: dict):
    cfg=live_config()
    cert_name=str(payload.get("certificate_name", "")).strip()
    if not cfg["available"]: raise HTTPException(503,cfg["reason"])
    if cert_name not in cfg["allowed_cert_names"]: raise HTTPException(400,"Certificate name is not in the configured live allowlist")
    iid=str(uuid.uuid4())
    con=db(); con.execute("INSERT INTO incidents(id,certificate_id,type,status,created_at,mode,target_name) VALUES(?,NULL,?,'pending_approval',datetime('now'),'live',?)",(iid,"certbot_renewal",cert_name)); con.commit(); con.close()
    append_audit(DB,"live_approval_requested",f"Certbot live renewal requested for allowlisted certificate {cert_name}; awaiting separate human approval")
    return {"incident_id":iid,"hostname":cert_name,"status":"pending_approval","mode":"live"}

@app.post("/api/incidents/{incident_id}/approve")
def approve(incident_id:str,req:ApprovalRequest):
    con=db(); inc=con.execute("SELECT * FROM incidents WHERE id=?",(incident_id,)).fetchone(); con.close()
    if not inc: raise HTTPException(404,"Incident not found")
    if inc["mode"] == "live":
        cfg=live_config(); expected=os.getenv("PKI_LIVE_APPROVAL_TOKEN", "")
        if not cfg["available"]: raise HTTPException(503,cfg["reason"])
        if not req.approver.strip() or not expected or not req.approval_token or not hmac.compare_digest(req.approval_token,expected):
            raise HTTPException(403,"Valid live administrator approval token and approver name are required")
        if req.confirmation != "RENEW LIVE CERTIFICATE": raise HTTPException(400,"Type the exact confirmation: RENEW LIVE CERTIFICATE")
        con=db(); con.execute("UPDATE incidents SET status='approved',approved_at=datetime('now') WHERE id=? AND status='pending_approval'",(incident_id,)); con.commit(); con.close()
        append_audit(DB,"live_human_approval",f"Live Certbot renewal approved by {req.approver} for {inc['target_name']}")
        try:
            result=renew_and_verify(inc["target_name"])
            con=db(); con.execute("UPDATE incidents SET status='resolved',resolved_at=datetime('now') WHERE id=?",(incident_id,)); con.commit(); con.close()
            append_audit(DB,"live_certbot_renewal_verified",result["verification"])
            return result
        except (LiveIntegrationError, OSError, subprocess.TimeoutExpired, Exception) as e:
            con=db(); con.execute("UPDATE incidents SET status='failed',error=? WHERE id=?",(str(e)[:2000],incident_id)); con.commit(); con.close()
            append_audit(DB,"live_certbot_renewal_failed",f"{inc['target_name']}: {str(e)[:1000]}")
            raise HTTPException(502,"Live renewal/verification failed: "+str(e))
    try:
        result=ResponderAgent(DB).approve_and_remediate(incident_id,req.approver)
        ScannerAgent(DB).scan()
        return result
    except ValueError as e: raise HTTPException(400,str(e))

@app.post("/api/incidents/{incident_id}/reject")
def reject(incident_id:str):
    con=db()
    row=con.execute("SELECT status FROM incidents WHERE id=?",(incident_id,)).fetchone()
    if not row or row["status"]!="pending_approval": con.close(); raise HTTPException(400,"Incident is not pending approval")
    con.execute("UPDATE incidents SET status='rejected' WHERE id=?",(incident_id,)); con.commit(); con.close()
    append_audit(DB,"human_rejection",f"Incident {incident_id} rejected by operator")
    return {"status":"rejected"}

@app.get("/api/ct")
def ct():
    con=db()
    rows=con.execute("SELECT * FROM ct_feed ORDER BY hostname").fetchall()
    inventory={r[0] for r in con.execute("SELECT hostname FROM certificates WHERE active=1").fetchall()}
    out=[]
    for r in rows:
        item=dict(r); item["in_inventory"]=r["hostname"] in inventory
        item["flagged"]=not bool(r["authorized"]) or not item["in_inventory"]
        out.append(item)
    con.close(); return out

@app.get("/api/audit")
def audit():
    con=db(); rows=con.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 100").fetchall(); con.close()
    return {"events":[dict(r) for r in rows],"integrity":verify_chain(DB)}

@app.get("/api/agents")
def agents():
    return [
      {"name":"Scanner Agent","role":"Discovers and inventories local sandbox certificates; runs deterministic X.509 risk rules.","handoff":"Structured inventory and evidence-backed findings to Risk Analyst."},
      {"name":"Risk Analyst Agent","role":"Prioritises only scanner-produced findings and calculates the documented health score.","handoff":"Risk report and evidence to human operator / Responder approval queue."},
      {"name":"Responder Agent","role":"Creates incident requests and performs sandbox remediation only after explicit human approval.","handoff":"Local replacement, verification record, mock notification and audit events."}
    ]
