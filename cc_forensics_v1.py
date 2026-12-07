#!/usr/bin/env python3
"""
cc_forensics.py - extract forensic data from Claude Code local artifacts.
by: gideon - kalAImero (AI Vibecoding)

Inputs (read-only, never modified):
  --project   %USERPROFILE%\\.claude\\projects\\<project>\\   (session *.jsonl, subagents\\*.jsonl + *.meta.json)
  --history   %USERPROFILE%\\.claude\\history.jsonl          (optional)
  --file-history %USERPROFILE%\\.claude\\file-history\\       (optional, maps backup files to paths)

Note: you can also provide a whole project folder (multiple sessions) or single session file within a directroy as they might get alot.
Note: Tested with Claude Code within Visual Studio, Claude Code bundled within Claude-Desktop etc. - ClaudeCode 2.1.337

Output folder (default .\\cc_forensics_out):
  report.md          summary + findings
  manifest.csv       SHA-256 / size / mtime of every input file (chain of custody)
  sessions.csv       one row per session: identity, host, versions, models, auth, cost, parent session
  prompts.csv        every human / queued / headless prompt, from transcripts AND history.jsonl
  tool_calls.csv     every tool call: input, output, error, permission decision, root prompt
  tool_calls.jsonl   same, untruncated
  mcp_calls.csv      subset: MCP / server-side / remote tool calls
  file_ops.csv       Write/Edit/Read/NotebookEdit + file-history backups (with backup file names)
  subagents.csv      spawned subagents (meta.json + linkage to parent tool call)
  capabilities.csv   tools, MCP servers, skills, agents, plugins that were AVAILABLE to the model
  iocs.csv           URLs, domains, IPs, UNC/Windows paths seen in prompts, commands and outputs
  timeline.csv       every event, all sessions, sorted by UTC time
  conversations\\<session>.md   readable transcript per session (incl. subagents)
  parse_errors.csv   lines that failed to parse (tampering / truncation indicator)

Python 3.8+, standard library only.
"""
import argparse, csv, datetime as dt, hashlib, json, os, re, sys
from collections import Counter, defaultdict

CSV_CELL_MAX = 32000  # Excel limit is 32767

# ---------------------------------------------------------------- helpers
def iso(ts):
    """Normalise epoch-ms / ISO strings to ISO-8601 UTC."""
    if ts is None or ts == "":
        return ""
    if isinstance(ts, (int, float)):
        return dt.datetime.fromtimestamp(ts / 1000, dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return str(ts)

def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def cut(s, n=CSV_CELL_MAX):
    s = "" if s is None else (s if isinstance(s, str) else json.dumps(s, ensure_ascii=False))
    return s if len(s) <= n else s[:n] + f"...[truncated {len(s) - n} chars]"

def text_of(content):
    """Flatten message content / tool_result content to plain text."""
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        out = []
        for b in content:
            if isinstance(b, dict):
                if b.get("type") == "text":
                    out.append(b.get("text", ""))
                elif b.get("type") == "image":
                    out.append("[image]")
                elif "content" in b:
                    out.append(text_of(b["content"]))
            else:
                out.append(str(b))
        return "\n".join(out)
    return json.dumps(content, ensure_ascii=False)

def read_jsonl(path, errors):
    rows = []
    with open(path, "r", encoding="utf-8-sig", errors="replace") as f:
        for n, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                r = json.loads(line)
                r["_file"], r["_line"] = path, n
                rows.append(r)
            except json.JSONDecodeError as e:
                errors.append({"file": path, "line": n, "error": str(e), "raw": cut(line, 500)})
    return rows

def write_csv(path, rows, fields):
    with open(path, "w", newline="", encoding="utf-8-sig") as f:  # BOM so Excel reads UTF-8
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow({k: cut(r.get(k)) for k in fields})

def tool_category(name):
    if not name:
        return ""
    if name.startswith("mcp__"):
        return "mcp"
    if name in ("Agent", "Task"):
        return "subagent"
    if name in ("Bash", "PowerShell", "BashOutput", "KillShell", "Monitor"):
        return "shell"
    if name in ("Write", "Edit", "MultiEdit", "Read", "NotebookEdit", "Glob", "Grep", "LS"):
        return "file"
    if name in ("WebFetch", "WebSearch"):
        return "network"
    if name in ("CronCreate", "CronDelete", "RemoteTrigger", "PushNotification", "SendMessage"):
        return "remote/scheduling"
    return "builtin"

def mcp_server(name):
    # mcp__<server>__<tool>   (server may itself contain single underscores)
    if name and name.startswith("mcp__"):
        parts = name.split("__")
        return parts[1] if len(parts) > 2 else ""
    return ""

URL_RE = re.compile(r"\bhttps?://[^\s\"'<>`)\]}]+", re.I)
IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{1,5})?\b")
UNC_RE = re.compile(r"\\\\[A-Za-z0-9._$-]+\\[^\s\"'<>|]+")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|ai|dev|app|co|at|de|ch|eu|ru|cn|xyz|info|biz|cloud|sh|me|ly|gg|tk|top|site|online)\b", re.I)

WIN_COM_EXES = {"chcp.com", "more.com", "tree.com", "format.com", "mode.com", "command.com", "edit.com", "sort.com", "diskcomp.com", "diskcopy.com"}

def iocs_in(text):
    if not text:
        return []
    out = [("url", m) for m in URL_RE.findall(text)]
    out += [("ip", m) for m in IP_RE.findall(text) if not m.startswith(("0.", "127.0.0.1"))]
    out += [("unc", m) for m in UNC_RE.findall(text)]
    out += [("domain", m.lower()) for m in DOMAIN_RE.findall(text) if m.lower() not in WIN_COM_EXES]
    return out

def is_human_prompt(r):
    """A user record that is a typed/queued prompt, not a tool result or injected meta text."""
    if r.get("type") != "user" or r.get("isMeta"):
        return False
    c = (r.get("message") or {}).get("content")
    if isinstance(c, str):
        return True
    if isinstance(c, list):
        if any(isinstance(b, dict) and b.get("type") == "tool_result" for b in c):
            return False
        return any(isinstance(b, dict) and b.get("type") == "text" and not b.get("text", "").startswith("<ide_") for b in c)
    return False

def prompt_text(r):
    c = (r.get("message") or {}).get("content")
    if isinstance(c, str):
        return c.lstrip("\ufeff")
    return "\n".join(b.get("text", "") for b in c if isinstance(b, dict) and b.get("type") == "text"
                     and not b.get("text", "").startswith("<ide_"))

# ---------------------------------------------------------------- main extraction
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--project", required=True, help="~/.claude/projects/<project> folder")
    ap.add_argument("--history", help="~/.claude/history.jsonl")
    ap.add_argument("--file-history", help="~/.claude/file-history folder (optional)")
    ap.add_argument("--out", default="cc_forensics_out", help="output folder")
    a = ap.parse_args()

    out = a.out
    os.makedirs(os.path.join(out, "conversations"), exist_ok=True)
    parse_errors, manifest = [], []

    # ---- collect input files
    jsonl_files, meta_files = [], []
    for root, _, files in os.walk(a.project):
        for fn in files:
            p = os.path.join(root, fn)
            if fn.endswith(".jsonl"):
                jsonl_files.append(p)
            elif fn.endswith(".meta.json"):
                meta_files.append(p)
    inputs = jsonl_files + meta_files + ([a.history] if a.history else [])
    for p in inputs:
        st = os.stat(p)
        manifest.append({"file": p, "sha256": sha256_file(p), "bytes": st.st_size,
                         "mtime_utc": iso(st.st_mtime * 1000), "ctime_utc": iso(st.st_ctime * 1000)})

    # ---- load all records
    records = []
    for p in sorted(jsonl_files):
        rows = read_jsonl(p, parse_errors)
        is_sub = os.path.basename(os.path.dirname(p)) == "subagents"
        # records without sessionId (snapshots etc.) inherit the file's dominant sessionId
        dom = Counter(r.get("sessionId") or r.get("session_id") for r in rows if r.get("sessionId") or r.get("session_id"))
        fallback = dom.most_common(1)[0][0] if dom else (
            os.path.basename(os.path.dirname(os.path.dirname(p))) if is_sub else os.path.splitext(os.path.basename(p))[0])
        for r in rows:
            r["_subagent_file"] = is_sub
            if not r.get("sessionId"):
                r["sessionId"] = r.get("session_id") or fallback
        records += rows

    metas = {}
    for p in meta_files:
        try:
            m = json.load(open(p, encoding="utf-8-sig"))
            agent_id = os.path.basename(p).replace(".meta.json", "").replace("agent-", "")
            m["_agentId"], m["_file"] = agent_id, p
            m["_sessionId"] = os.path.basename(os.path.dirname(os.path.dirname(p)))
            metas[agent_id] = m
        except Exception as e:
            parse_errors.append({"file": p, "line": 0, "error": str(e), "raw": ""})

    by_uuid = {r["uuid"]: r for r in records if r.get("uuid")}

    # ---- root-prompt resolution (walk parentUuid up to a human prompt)
    root_cache = {}
    def root_prompt(r):
        start = r.get("uuid")
        if start in root_cache:
            return root_cache[start]
        seen, cur = set(), r
        while cur and cur.get("uuid") not in seen:
            seen.add(cur.get("uuid"))
            if is_human_prompt(cur):
                res = (cur.get("uuid"), iso(cur.get("timestamp")), prompt_text(cur))
                break
            cur = by_uuid.get(cur.get("parentUuid"))
        else:
            res = ("", "", "")
        if start:
            root_cache[start] = res
        return res

    # ---- per-session aggregation
    S = defaultdict(lambda: defaultdict(set))
    first_ts, last_ts, rec_count = {}, {}, Counter()
    prompts, tool_calls, file_ops, caps, iocs, timeline = [], [], [], [], [], []
    tool_index = {}  # tool_use_id -> tool_call dict
    convo = defaultdict(list)

    def ioc_scan(text, r, where):
        for kind, val in iocs_in(text):
            iocs.append({"type": kind, "value": val, "where": where, "sessionId": r.get("sessionId"),
                         "agentId": r.get("agentId", ""), "timestamp": iso(r.get("timestamp")), "uuid": r.get("uuid", "")})

    def tl(r, event, actor="", tool="", summary="", detail=""):
        timeline.append({"timestamp": iso(r.get("timestamp")), "sessionId": r.get("sessionId"),
                         "agentId": r.get("agentId", ""), "event": event, "actor": actor, "tool": tool,
                         "summary": cut(summary, 300), "detail": cut(detail, 2000), "uuid": r.get("uuid", ""),
                         "promptId": r.get("promptId", ""), "source": f'{os.path.basename(r["_file"])}:{r["_line"]}'})

    for r in records:
        sid, t, ts = r.get("sessionId"), r.get("type"), r.get("timestamp")
        s = S[sid]
        rec_count[sid] += 1
        if ts:
            first_ts[sid] = min(first_ts.get(sid, ts), ts)
            last_ts[sid] = max(last_ts.get(sid, ts), ts)
        for k in ("cwd", "version", "entrypoint", "userType", "gitBranch"):
            if r.get(k):
                s[k].add(str(r[k]))
        s["files"].add(r["_file"])

        if t == "session-owner" or t == "bridge-session":
            s["accountUuid"].add(r.get("accountUuid") or r.get("ownerAccountUuid") or "")
            s["organizationUuid"].add(r.get("organizationUuid") or r.get("ownerOrganizationUuid") or "")
            if r.get("bridgeSessionId"):
                s["bridgeSessionId"].add(r["bridgeSessionId"])
        elif t == "api-request-route":
            s["auth"].add(f'{r.get("provider")}/{r.get("credential")}')
        elif t == "api-request":
            p = r.get("params") or {}
            s["models"].add(p.get("model", ""))
            s["querySource"].add(r.get("querySource", ""))
        elif t in ("mode", "permission-mode"):
            s["permissionMode"].add(r.get("permissionMode") or r.get("mode") or "")
            tl(r, "permission_mode", summary=r.get("permissionMode") or r.get("mode"))
        elif t == "api-request-blob":
            s["apiRequestBlobs"].add(r.get("hash", "")[:12])
        elif t == "ai-title":
            s["title"].add(r.get("aiTitle", ""))
        elif t == "cost-state":
            s["costUSD"] = {round(r.get("totalCostUSD", 0), 4)}
            s["linesAdded"] = {r.get("totalLinesAdded", 0)}
            s["linesRemoved"] = {r.get("totalLinesRemoved", 0)}
        elif t == "derived-from":
            for d in r.get("sessions", []):
                s["parentSession"].add(f'{d.get("id")} via {d.get("via")}')
        elif t == "queue-operation":
            op, txt = r.get("operation"), str(r.get("content") or "").lstrip("\ufeff")
            tl(r, f"queue_{op}", summary=txt or "(prompt handed to model)")
            if op == "enqueue" and txt:
                prompts.append({"timestamp": iso(ts), "sessionId": sid, "source": "transcript:queue-operation",
                                "origin": "queued input (headless -p/SDK, or typed while busy)", "prompt": txt})
                ioc_scan(txt, r, "queued prompt")
            elif op == "remove":
                s["removedQueuedPrompts"].add(txt)
        elif t == "system":
            sub = r.get("subtype")
            if sub == "local_command":
                m = re.search(r"<command-name>(.*?)</command-name>", r.get("content", ""))
                tl(r, "slash_command", "human", summary=m.group(1) if m else r.get("content"))
            elif sub == "api_error" or r.get("level") == "error":
                err = (r.get("error") or {}).get("formatted") or r.get("content")
                tl(r, "error", summary=err)
                s["errors"].add(cut(err, 120))
            elif sub == "away_summary":
                tl(r, "away_summary", "model", summary=r.get("content"))
        elif t == "attachment":
            att = r.get("attachment") or {}
            at = att.get("type")
            if at == "environment":
                snap = att.get("snapshot") or {}
                s["os"].add(snap.get("osVersion", "")); s["platform"].add(snap.get("platform", ""))
                for d in snap.get("additionalWorkingDirectories") or []:
                    s["additionalDirs"].add(d)
            elif at == "session_context":
                m = re.search(r"[\w.+-]+@[\w-]+\.[\w.-]+", json.dumps(att.get("context")))
                if m: s["email"].add(m.group(0).rstrip("."))
            elif at == "credential_org":
                s["organizationUuid"].add(att.get("organizationUuid", ""))
            elif at == "model":
                s["models"].add((att.get("identity") or {}).get("modelId", ""))
            elif at == "auto_mode":
                s["autoMode"].add(json.dumps({k: v for k, v in att.items() if k != "type"}))
            elif at == "deferred_tools_delta":
                for n in att.get("addedNames", []):
                    caps.append({"sessionId": sid, "kind": "mcp_tool" if n.startswith("mcp__") else "tool",
                                 "name": n, "mcp_server": mcp_server(n), "timestamp": iso(ts)})
            elif at == "mcp_instructions_delta":
                for n in att.get("addedNames", []):
                    caps.append({"sessionId": sid, "kind": "mcp_server", "name": n, "timestamp": iso(ts)})
            elif at == "skill_listing":
                for line in str(att.get("content", "")).splitlines():
                    m = re.match(r"-\s+([^:]+):", line)
                    if m:
                        caps.append({"sessionId": sid, "kind": "skill/plugin", "name": m.group(1).strip(), "timestamp": iso(ts)})
            elif at == "agent_listing_delta":
                for n in att.get("addedTypes", []):
                    caps.append({"sessionId": sid, "kind": "agent_type", "name": n, "timestamp": iso(ts)})
            elif at == "queued_command":
                txt = att.get("prompt", "")
                prompts.append({"timestamp": iso(att.get("timestamp") or ts), "sessionId": sid,
                                "source": "transcript:queued_command", "origin": json.dumps(att.get("origin")),
                                "prompt": txt, "uuid": r.get("uuid"), "promptId": ""})
                tl(r, "prompt_queued", "human", summary=txt)
            elif at == "edited_text_file":
                file_ops.append({"timestamp": iso(ts), "sessionId": sid, "op": "user/external edit noticed",
                                 "path": att.get("filename"), "detail": cut(att.get("snippet"), 2000)})
            elif at == "prompt_snapshot":
                sp = json.dumps(att.get("systemPrompt"), ensure_ascii=False)
                s["systemPromptSha256"].add(hashlib.sha256(sp.encode()).hexdigest()[:16])
        elif t in ("file-history-snapshot", "file-history-delta"):
            items = []
            if t == "file-history-delta":
                items = [(r.get("trackingPath"), r.get("backup") or {})]
            else:
                items = list(((r.get("snapshot") or {}).get("trackedFileBackups") or {}).items())
            for path, b in items:
                expected = hashlib.sha256((path or "").encode("utf-8")).hexdigest()[:16]
                file_ops.append({"timestamp": iso(b.get("backupTime") or r.get("timestamp")), "sessionId": sid,
                                 "op": f"file-history v{b.get('version')}", "path": path,
                                 "backupFileName": b.get("backupFileName") or "(none - file did not exist before)",
                                 "expectedBackupPrefix": expected, "realParentDir": b.get("realParentDir"),
                                 "snapshotMessageId": r.get("snapshotMessageId") or r.get("messageId")})

        # ---- messages
        msg = r.get("message")
        if not isinstance(msg, dict):
            continue
        content = msg.get("content")
        actor = f'subagent:{r.get("agentId")}' if r.get("isSidechain") or r.get("agentId") else ("human" if t == "user" else "model")

        if is_human_prompt(r):
            txt = prompt_text(r)
            origin = json.dumps(r.get("origin")) if r.get("origin") else ("subagent-task" if r.get("isSidechain") else "")
            prompts.append({"timestamp": iso(ts), "sessionId": sid, "agentId": r.get("agentId", ""),
                            "source": "transcript", "origin": origin, "promptSource": r.get("promptSource", ""),
                            "permissionMode": r.get("permissionMode", ""), "prompt": txt,
                            "uuid": r.get("uuid"), "promptId": r.get("promptId", "")})
            tl(r, "prompt", actor if r.get("agentId") else "human", summary=txt)
            convo[sid].append((ts, f"### {iso(ts)}  USER {('(' + actor + ')') if r.get('agentId') else ''}\n\n{txt}\n"))
            ioc_scan(txt, r, "prompt")
            continue

        if t == "assistant" and isinstance(content, list):
            s["models"].add(msg.get("model", ""))
            for b in content:
                bt = b.get("type")
                if bt == "text" and b.get("text"):
                    convo[sid].append((ts, f"### {iso(ts)}  ASSISTANT {('(' + actor + ')') if r.get('agentId') else ''}\n\n{b['text']}\n"))
                    tl(r, "assistant_text", actor, summary=b["text"])
                elif bt == "thinking":
                    th = b.get("thinking", "")
                    tl(r, "thinking", actor, summary=th if th else f"[redacted/empty, signature {len(b.get('signature', ''))} chars]")
                elif bt in ("tool_use", "server_tool_use", "mcp_tool_use"):
                    name = b.get("name", "")
                    rp = root_prompt(r)
                    inp = b.get("input") or {}
                    tc = {"timestamp": iso(ts), "sessionId": sid, "agentId": r.get("agentId", ""),
                          "tool_use_id": b.get("id"), "block_type": bt, "tool": name,
                          "category": "mcp" if bt == "mcp_tool_use" else ("server-side" if bt == "server_tool_use" else tool_category(name)),
                          "mcp_server": b.get("server_name") or mcp_server(name),
                          "caller": json.dumps(b.get("caller")) if b.get("caller") else "",
                          "command": inp.get("command", "") if isinstance(inp, dict) else "",
                          "description": inp.get("description", "") if isinstance(inp, dict) else "",
                          "input": json.dumps(inp, ensure_ascii=False),
                          "root_prompt_uuid": rp[0], "root_prompt_time": rp[1], "root_prompt": rp[2],
                          "model": msg.get("model", ""), "requestId": r.get("requestId", ""),
                          "assistant_uuid": r.get("uuid"), "source": f'{os.path.basename(r["_file"])}:{r["_line"]}',
                          "result_time": "", "is_error": "", "stdout": "", "stderr": "", "result": "",
                          "interrupted": "", "permissionDecision": "", "sandboxed": ""}
                    tool_calls.append(tc); tool_index[b.get("id")] = tc
                    s["tools"].add(name)
                    tl(r, "tool_call", actor, name, tc["command"] or tc["description"] or tc["input"], tc["input"])
                    ioc_scan(tc["input"], r, f"tool input {name}")
                    if isinstance(inp, dict) and name in ("Write", "Edit", "MultiEdit", "Read", "NotebookEdit"):
                        file_ops.append({"timestamp": iso(ts), "sessionId": sid, "agentId": r.get("agentId", ""),
                                         "op": name, "path": inp.get("file_path") or inp.get("notebook_path"),
                                         "tool_use_id": b.get("id"), "root_prompt": rp[2][:300],
                                         "detail": cut(inp.get("content") or inp.get("new_string") or "", 2000)})
                    convo[sid].append((ts, f"### {iso(ts)}  TOOL CALL {name} {('(' + actor + ')') if r.get('agentId') else ''}\n\n```\n{tc['command'] or tc['input']}\n```\n"))
            continue

        if t == "user" and isinstance(content, list):
            for b in content:
                if b.get("type") not in ("tool_result", "mcp_tool_result", "web_search_tool_result"):
                    continue
                tc = tool_index.get(b.get("tool_use_id"))
                tur = r.get("toolUseResult")
                res_txt = text_of(b.get("content"))
                if tc is None:
                    tc = {"tool_use_id": b.get("tool_use_id"), "tool": "(orphan result - call not found)", "sessionId": sid}
                    tool_calls.append(tc)
                tc["result_time"] = iso(ts)
                tc["is_error"] = b.get("is_error", "")
                tc["result"] = res_txt
                if isinstance(tur, dict):
                    tc["stdout"], tc["stderr"] = tur.get("stdout", ""), tur.get("stderr", "")
                    tc["interrupted"] = tur.get("interrupted", "")
                    if tur.get("agentId"):
                        tc["spawned_agentId"] = tur["agentId"]
                        tc["subagent_tools"] = json.dumps(tur.get("toolsUsed") or tur.get("toolStats"))
                if r.get("permissionDecision"):
                    tc["permissionDecision"] = json.dumps(r["permissionDecision"])
                if "sandboxed" in r:
                    tc["sandboxed"] = r["sandboxed"]
                tl(r, "tool_result", "system", tc.get("tool", ""), ("ERROR: " if b.get("is_error") else "") + res_txt, res_txt)
                ioc_scan(res_txt, r, f"tool output {tc.get('tool', '')}")
                convo[sid].append((ts, f"### {iso(ts)}  TOOL RESULT {'(error)' if b.get('is_error') else ''}\n\n```\n{cut(res_txt, 4000)}\n```\n"))

    # ---- history.jsonl
    hist_sessions = set()
    if a.history:
        for r in read_jsonl(a.history, parse_errors):
            hist_sessions.add(r.get("sessionId"))
            prompts.append({"timestamp": iso(r.get("timestamp")), "sessionId": r.get("sessionId"),
                            "source": "history.jsonl", "origin": "interactive", "project": r.get("project"),
                            "prompt": r.get("display"),
                            "pastedContents": json.dumps(r.get("pastedContents")) if r.get("pastedContents") else ""})
            hr = {"timestamp": r.get("timestamp"), "sessionId": r.get("sessionId"), "uuid": "", "_file": a.history, "_line": r["_line"]}
            tl(hr, "prompt(history)", "human", summary=r.get("display"), detail=r.get("project"))
            ioc_scan(r.get("display", "") + json.dumps(r.get("pastedContents") or {}), hr, "history prompt")

    # ---- subagents
    subagents = []
    for aid, m in metas.items():
        parent = tool_index.get(m.get("toolUseId"), {})
        subagents.append({"agentId": aid, "sessionId": m["_sessionId"], "agentType": m.get("agentType"),
                          "isBuiltIn": m.get("isBuiltIn"), "description": m.get("description"),
                          "model": m.get("model"), "spawnDepth": m.get("spawnDepth"),
                          "nonInteractive": m.get("requestNonInteractive"), "finished": m.get("finished"),
                          "parent_tool_use_id": m.get("toolUseId"), "parent_call_time": parent.get("timestamp"),
                          "task_prompt": json.loads(parent.get("input", "{}")).get("prompt") if parent else "",
                          "root_prompt": parent.get("root_prompt", ""), "meta": json.dumps(m)})
    # link subagent tool calls to the human root prompt of the parent session
    sub_root = {s_["agentId"]: s_["root_prompt"] for s_ in subagents}
    for tc in tool_calls:
        if tc.get("agentId") and tc["agentId"] in sub_root:
            tc["root_prompt"] = f'[via subagent task] {tc.get("root_prompt", "")}  <= parent: {sub_root[tc["agentId"]]}'

    # ---- file-history folder (optional): map backup files on disk to paths
    if a.file_history:
        prefix_to_path = {fo["expectedBackupPrefix"]: fo["path"] for fo in file_ops if fo.get("expectedBackupPrefix")}
        for root, _, files in os.walk(a.file_history):
            for fn in files:
                p = os.path.join(root, fn)
                pre = fn.split("@")[0]
                st = os.stat(p)
                file_ops.append({"timestamp": iso(st.st_mtime * 1000), "sessionId": os.path.basename(root),
                                 "op": "backup file on disk", "path": prefix_to_path.get(pre, "(unknown path)"),
                                 "backupFileName": fn, "detail": f"sha256={sha256_file(p)} bytes={st.st_size} file={p}"})

    # ---- sessions table
    all_sids = set(S) | hist_sessions
    sessions = []
    for sid in sorted(all_sids):
        s = S.get(sid, {})
        j = lambda k: "; ".join(sorted(str(x) for x in s.get(k, set()) if x not in ("", None))) if s else ""
        hist_n = sum(1 for p in prompts if p["sessionId"] == sid and p["source"] == "history.jsonl")
        sessions.append({"sessionId": sid, "first_utc": first_ts.get(sid, ""), "last_utc": last_ts.get(sid, ""),
                         "records": rec_count.get(sid, 0), "history_prompts": hist_n,
                         "transcript_present": "yes" if sid in S else "NO (only in history.jsonl)",
                         "title": j("title"), "cwd": j("cwd"), "additionalDirs": j("additionalDirs"),
                         "entrypoint": j("entrypoint"), "version": j("version"), "os": j("os"),
                         "email": j("email"), "accountUuid": j("accountUuid"), "organizationUuid": j("organizationUuid"),
                         "bridgeSessionId": j("bridgeSessionId"), "auth": j("auth"), "models": j("models"),
                         "permissionMode": j("permissionMode"), "autoMode": j("autoMode"),
                         "parentSession": j("parentSession"), "tools_used": j("tools"), "costUSD": j("costUSD"),
                         "errors": j("errors"), "removedQueuedPrompts": j("removedQueuedPrompts"),
                         "api_request_bodies_logged": len(s.get("apiRequestBlobs", ())) if s else 0, "systemPromptSha256": j("systemPromptSha256"), "files": j("files")})

    # ---- dedupe
    iocs_u = list({(i["type"], i["value"], i["sessionId"], i["where"]): i for i in iocs}.values())
    caps_u = list({(c["sessionId"], c["kind"], c["name"]): c for c in caps}.values())
    timeline.sort(key=lambda x: x["timestamp"] or "")
    # same prompt recorded as queue-operation / queued_command AND as transcript prompt -> keep one, list other sources
    rank = {"transcript": 0, "transcript:queued_command": 1, "transcript:queue-operation": 2}
    merged = {}
    for p_ in sorted(prompts, key=lambda x: rank.get(x["source"], 9)):
        if p_["source"] == "history.jsonl":
            merged[id(p_)] = p_
            continue
        key = (p_["sessionId"], p_.get("agentId", ""), (p_["prompt"] or "").strip()[:500])
        if key in merged:
            merged[key]["also_in"] = ";".join(filter(None, [merged[key].get("also_in"), p_["source"]]))
        else:
            merged[key] = p_
    prompts = list(merged.values())
    prompts.sort(key=lambda x: x["timestamp"] or "")

    # ---- write outputs
    write_csv(os.path.join(out, "manifest.csv"), manifest, ["file", "sha256", "bytes", "mtime_utc", "ctime_utc"])
    write_csv(os.path.join(out, "sessions.csv"), sessions, list(sessions[0].keys()) if sessions else ["sessionId"])
    write_csv(os.path.join(out, "prompts.csv"), prompts, ["timestamp", "sessionId", "agentId", "source", "also_in", "origin",
              "promptSource", "permissionMode", "project", "prompt", "pastedContents", "uuid", "promptId"])
    tc_fields = ["timestamp", "sessionId", "agentId", "tool", "category", "mcp_server", "block_type", "caller",
                 "command", "description", "input", "is_error", "stdout", "stderr", "result", "interrupted",
                 "permissionDecision", "sandboxed", "result_time", "root_prompt_time", "root_prompt",
                 "root_prompt_uuid", "spawned_agentId", "subagent_tools", "model", "tool_use_id", "requestId",
                 "assistant_uuid", "source"]
    write_csv(os.path.join(out, "tool_calls.csv"), tool_calls, tc_fields)
    with open(os.path.join(out, "tool_calls.jsonl"), "w", encoding="utf-8") as f:
        for tc in tool_calls:
            f.write(json.dumps(tc, ensure_ascii=False) + "\n")
    write_csv(os.path.join(out, "mcp_calls.csv"),
              [t_ for t_ in tool_calls if t_.get("category") in ("mcp", "server-side", "network", "remote/scheduling")], tc_fields)
    # snapshots repeat every tracked file -> keep first sighting of each (session, path, version)
    seen_fh, fo_u = set(), []
    for fo in sorted(file_ops, key=lambda x: x.get("timestamp") or ""):
        if fo["op"].startswith("file-history"):
            k = (fo["sessionId"], fo["path"], fo["op"])
            if k in seen_fh:
                continue
            seen_fh.add(k)
        fo_u.append(fo)
    file_ops = fo_u
    write_csv(os.path.join(out, "file_ops.csv"), file_ops, ["timestamp", "sessionId", "agentId", "op", "path",
              "backupFileName", "expectedBackupPrefix", "realParentDir", "snapshotMessageId", "tool_use_id",
              "root_prompt", "detail"])
    write_csv(os.path.join(out, "subagents.csv"), subagents, ["agentId", "sessionId", "agentType", "isBuiltIn",
              "description", "model", "spawnDepth", "nonInteractive", "finished", "parent_tool_use_id",
              "parent_call_time", "task_prompt", "root_prompt", "meta"])
    write_csv(os.path.join(out, "capabilities.csv"), caps_u, ["sessionId", "kind", "name", "mcp_server", "timestamp"])
    write_csv(os.path.join(out, "iocs.csv"), sorted(iocs_u, key=lambda x: (x["type"], x["value"])),
              ["type", "value", "where", "sessionId", "agentId", "timestamp", "uuid"])
    write_csv(os.path.join(out, "timeline.csv"), timeline, ["timestamp", "sessionId", "agentId", "event", "actor",
              "tool", "summary", "detail", "uuid", "promptId", "source"])
    write_csv(os.path.join(out, "parse_errors.csv"), parse_errors, ["file", "line", "error", "raw"])
    for sid, items in convo.items():
        items.sort(key=lambda x: x[0] or "")
        with open(os.path.join(out, "conversations", f"{sid}.md"), "w", encoding="utf-8") as f:
            f.write(f"# Session {sid}\n\n" + "\n".join(x[1] for x in items))

    # ---- findings / report
    F = []
    only_hist = [s_["sessionId"] for s_ in sessions if s_["transcript_present"].startswith("NO")]
    no_hist = [sid for sid in S if sid not in hist_sessions and a.history]
    if only_hist:
        F.append(f"{len(only_hist)} session(s) in history.jsonl have NO transcript in this project folder "
                 f"(other project, deleted, or cleaned up): {', '.join(only_hist)}")
    if no_hist:
        F.append(f"{len(no_hist)} transcript session(s) have NO history.jsonl entry - typical for headless "
                 f"`claude -p` / SDK runs and subagents: {', '.join(sorted(no_hist))}")
    for s_ in sessions:
        pm = s_["permissionMode"]
        bypass = '"bypass": true' in s_["autoMode"]
        if bypass or any(x in pm for x in ("bypass", "auto", "acceptEdits", "dontAsk")):
            F.append(f"Session {s_['sessionId']}: permission mode [{pm or '-'}]"
                     f"{' + bypassPermissions active (no approval prompts)' if bypass else ''}")
        delivered = {p_["prompt"] for p_ in prompts if p_["sessionId"] == s_["sessionId"] and "queued_command" in
                     (p_["source"] + (p_.get("also_in") or ""))}
        cancelled = [x for x in S[s_["sessionId"]].get("removedQueuedPrompts", ()) if x not in delivered] if s_["sessionId"] in S else []
        if cancelled:
            F.append(f"Session {s_['sessionId']}: queued prompt(s) removed WITHOUT being delivered (cancelled): {cancelled}")
    errs = sum(1 for t_ in tool_calls if t_.get("is_error") is True)
    if errs:
        F.append(f"{errs} tool call(s) returned is_error=true (see tool_calls.csv)")
    if parse_errors:
        F.append(f"{len(parse_errors)} unparseable line(s) - possible truncation or tampering (parse_errors.csv)")
    net = [t_ for t_ in tool_calls if t_.get("category") in ("mcp", "network", "server-side")]
    if net:
        F.append(f"{len(net)} MCP/network/server-side tool call(s) (mcp_calls.csv)")

    cat = Counter(t_.get("category") for t_ in tool_calls)
    tools = Counter(t_.get("tool") for t_ in tool_calls)
    with open(os.path.join(out, "report.md"), "w", encoding="utf-8") as f:
        f.write(f"# Claude Code forensic extraction\n\nGenerated {iso(dt.datetime.now(dt.timezone.utc).timestamp() * 1000)}\n\n")
        f.write(f"- Project folder: `{a.project}`\n- history.jsonl: `{a.history}`\n- Input files hashed: {len(manifest)}\n")
        f.write(f"- Sessions: {len(sessions)} ({len(S)} with transcripts) | subagents: {len(subagents)}\n")
        f.write(f"- Prompts: {len(prompts)} | tool calls: {len(tool_calls)} | file ops: {len(file_ops)} | IOCs: {len(iocs_u)}\n\n")
        f.write("## Findings\n\n" + ("\n".join(f"- {x}" for x in F) or "- none") + "\n\n")
        f.write("## Tool calls by category\n\n" + "\n".join(f"- {k}: {v}" for k, v in cat.most_common()) + "\n\n")
        f.write("## Tool calls by tool\n\n" + "\n".join(f"- {k}: {v}" for k, v in tools.most_common()) + "\n\n")
        f.write("## Sessions\n\n| session | first (UTC) | last (UTC) | entrypoint | version | perm mode | account | title |\n|---|---|---|---|---|---|---|---|\n")
        for s_ in sessions:
            f.write(f"| {s_['sessionId']} | {s_['first_utc']} | {s_['last_utc']} | {s_['entrypoint']} | {s_['version']} | "
                    f"{s_['permissionMode']} | {s_['email'] or s_['accountUuid']} | {s_['title']} |\n")
        f.write("\n## Identities\n\n")
        for k in ("email", "accountUuid", "organizationUuid", "auth", "os", "bridgeSessionId"):
            vals = sorted({v for s_ in sessions for v in s_[k].split("; ") if v})
            f.write(f"- {k}: {', '.join(vals) or '-'}\n")
    print(f"done -> {os.path.abspath(out)}")
    for x in F:
        print(" *", x)

if __name__ == "__main__":
    main()
