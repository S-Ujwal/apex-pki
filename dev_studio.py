"""Local-first AI developer studio for the PKI sandbox.

Edits are limited to a small allowlist of source/UI files. AI changes are previewed
and require a separate explicit apply action. This is not a production deployment tool.
"""
from __future__ import annotations
import json, os, re, secrets, urllib.request, urllib.error
from pathlib import Path
from typing import Optional
from fastapi import APIRouter, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

router = APIRouter()
ROOT = Path(__file__).resolve().parent.parent
STATIC = Path(__file__).resolve().parent / "static"
BACKUPS = ROOT / ".studio_backups"
# Deliberately exclude PKI keys, certificates, databases, live remediation and approval code.
ALLOWED = {
    "app/static/index.html",
    "app/scanner_agent.py",
    "app/risk_analyst_agent.py",
    "README.md",
}
PROPOSALS: dict[str, dict] = {}


def safe_path(rel: str) -> Path:
    if rel not in ALLOWED:
        raise HTTPException(403, "This file is outside the Developer Studio edit allowlist.")
    target = (ROOT / rel).resolve()
    if ROOT.resolve() not in target.parents:
        raise HTTPException(403, "Invalid file path")
    return target


class ProposeRequest(BaseModel):
    instruction: str = Field(min_length=5, max_length=1800)
    provider: str = "gemini"
    model: str = "llama3.2:3b"
    api_key: Optional[str] = None


class ApplyRequest(BaseModel):
    proposal_id: str


class SaveRequest(BaseModel):
    path: str
    content: str = Field(max_length=180000)


def call_model(req: ProposeRequest, prompt: str) -> str:
    system = (
        "You are a careful software engineer modifying a local PKI training sandbox. "
        "Return ONLY valid JSON with this shape: {\"summary\":\"short summary\",\"changes\":[{\"path\":\"allowed relative path\",\"content\":\"complete new file content\"}]}. "
        "Only modify these paths: app/static/index.html, app/scanner_agent.py, app/risk_analyst_agent.py, README.md. "
        "Do not edit secrets, keys, certificates, databases, live remediation and approval code. "
        "Do not add network scanning, credential collection, shell execution, arbitrary file access, or production actions. "
        "Return complete file contents, not diffs. If unsafe, return no changes and explain why."
    )
    if req.provider == "gemini":
        api_key = os.getenv("GEMINI_API_KEY", "")
        if not api_key:
            raise HTTPException(503, "Gemini is not configured. Add GEMINI_API_KEY to the hosting environment.")
        model = req.model if req.model and req.model != "llama3.2:3b" else os.getenv("GEMINI_CODE_MODEL", "gemini-2.5-flash")
        payload = {"contents":[{"parts":[{"text":system + "\n\n" + prompt}]}],
                   "generationConfig":{"temperature":0.1,"responseMimeType":"application/json","maxOutputTokens":8192}}
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
        headers = {"Content-Type":"application/json"}
    elif req.provider == "ollama":
        payload = {"model": req.model or "llama3.2:3b", "stream": False, "format": "json",
                   "messages": [{"role":"system","content":system},{"role":"user","content":prompt}],
                   "options": {"temperature":0.1,"num_predict":7000}}
        url = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/") + "/api/chat"
        headers = {"Content-Type":"application/json"}
    elif req.provider == "openai":
        if not req.api_key or not req.api_key.startswith("sk-"):
            raise HTTPException(400, "Enter a valid OpenAI API key. It is used for this request only and is not saved.")
        payload = {"model": req.model or "gpt-4.1-mini", "temperature":0.1,
                   "response_format":{"type":"json_object"},
                   "messages":[{"role":"system","content":system},{"role":"user","content":prompt}]}
        url = "https://api.openai.com/v1/chat/completions"
        headers = {"Content-Type":"application/json", "Authorization":"Bearer " + req.api_key}
    else:
        raise HTTPException(400, "Provider must be gemini, ollama or openai")
    request = urllib.request.Request(url, data=json.dumps(payload).encode(), headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=180) as response:
            result = json.loads(response.read().decode("utf-8"))
        if req.provider == "ollama":
            return result.get("message", {}).get("content", "")
        if req.provider == "gemini":
            return "".join(x.get("text","") for x in result.get("candidates",[{}])[0].get("content",{}).get("parts",[]))
        return result["choices"][0]["message"]["content"]
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:700]
        raise HTTPException(502, f"AI provider returned HTTP {exc.code}: {detail}")
    except Exception as exc:
        raise HTTPException(502, f"Could not reach the AI provider: {exc}")


@router.get("/studio", response_class=HTMLResponse)
def studio_home():
    return (STATIC / "studio.html").read_text(encoding="utf-8")


@router.get("/api/studio/files")
def studio_files():
    items = []
    for rel in sorted(ALLOWED):
        p = safe_path(rel)
        items.append({"path": rel, "size": p.stat().st_size if p.exists() else 0})
    return {"files": items, "workspace": ROOT.name, "edit_scope": "allowlisted sandbox UI and analysis source files only"}


@router.get("/api/studio/file")
def studio_read(path: str):
    p = safe_path(path)
    if not p.is_file():
        raise HTTPException(404, "File not found")
    return {"path": path, "content": p.read_text(encoding="utf-8")}


@router.put("/api/studio/file")
def studio_save(req: SaveRequest):
    p = safe_path(req.path)
    if not p.is_file():
        raise HTTPException(404, "File not found")
    BACKUPS.mkdir(exist_ok=True)
    backup = BACKUPS / (req.path.replace("/", "__") + ".manual.bak")
    if not backup.exists():
        backup.write_text(p.read_text(encoding="utf-8"), encoding="utf-8")
    p.write_text(req.content, encoding="utf-8")
    return {"saved": True, "path": req.path, "backup": str(backup.relative_to(ROOT))}


@router.post("/api/studio/propose")
def studio_propose(req: ProposeRequest):
    context = []
    for rel in sorted(ALLOWED):
        p = safe_path(rel)
        if p.exists():
            content = p.read_text(encoding="utf-8")
            # Keep prompt bounded; index is the largest file.
            context.append({"path": rel, "content": content[:42000]})
    prompt = "USER REQUEST:\n" + req.instruction + "\n\nCURRENT ALLOWLISTED PROJECT FILES (JSON):\n" + json.dumps(context)
    raw = call_model(req, prompt)
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", raw, re.S)
        if not match:
            raise HTTPException(502, "The model did not return valid JSON. Try a smaller change or another model.")
        try: data = json.loads(match.group(0))
        except json.JSONDecodeError: raise HTTPException(502, "The model returned malformed JSON. No files were changed.")
    changes = data.get("changes", [])
    if not isinstance(changes, list) or len(changes) > 4:
        raise HTTPException(502, "The model returned an invalid number of file changes.")
    checked = []
    for item in changes:
        rel = item.get("path", "")
        p = safe_path(rel)
        content = item.get("content")
        if not isinstance(content, str) or len(content) > 180000:
            raise HTTPException(502, "A proposed file was missing content or exceeded the size limit.")
        old = p.read_text(encoding="utf-8") if p.exists() else ""
        checked.append({"path": rel, "before": old, "after": content})
    pid = secrets.token_urlsafe(18)
    PROPOSALS[pid] = {"summary": str(data.get("summary", "Proposed project update"))[:500], "changes": checked}
    return {"proposal_id": pid, "summary": PROPOSALS[pid]["summary"],
            "changes": [{"path": x["path"], "before": x["before"], "after": x["after"]} for x in checked],
            "requires_approval": True, "applied": False}


@router.post("/api/studio/apply")
def studio_apply(req: ApplyRequest):
    proposal = PROPOSALS.pop(req.proposal_id, None)
    if not proposal:
        raise HTTPException(404, "Proposal expired or not found. Generate it again.")
    BACKUPS.mkdir(exist_ok=True)
    applied = []
    for item in proposal["changes"]:
        p = safe_path(item["path"])
        # Back up the exact current version immediately before applying.
        backup = BACKUPS / (item["path"].replace("/", "__") + ".bak")
        backup.write_text(p.read_text(encoding="utf-8") if p.exists() else "", encoding="utf-8")
        tmp = p.with_suffix(p.suffix + ".studio-tmp")
        tmp.write_text(item["after"], encoding="utf-8")
        tmp.replace(p)
        applied.append({"path": item["path"], "backup": str(backup.relative_to(ROOT))})
    return {"applied": True, "summary": proposal["summary"], "files": applied,
            "note": "Changes are saved locally. Review and test the application before using it."}
