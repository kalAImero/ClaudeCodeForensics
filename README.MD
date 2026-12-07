# cc_forensics.py

## Update 07.12.26
Added a Velociraptor Artefact that pulls and parses the mentioned files via VQL. So you can either use the python file (manual aquisiton + cc_forensic does the parsing) or the velociraptor artefact (the velo artefacts pulls it and parses it)

## Preface
As a blueteamer - ever had malicous or strange claude.exe or claude-code behavior due to vibecodings of users on a host and were wondering: 
"WHY is he doing that?!". "WHAT god-forsaken prompt could have made him execute a password-dump/reading sensitive files or just persisting itself like malware?".
As a blueteamer, we see "what" is happening but often not the "WHY". That is why we have nice stuff like browser forensics. To achieve context. The same can be done with Claude-Code. 
The whole prompt-input/output chain is visible and the reasoning why Claude did x too - just as it is visible to the user but not the analyst/forensic expert. 


## What Is cc_forensics.py
This python script extracts forensic data from Claude Code's local artifacts on a host: prompts, conversations, tool calls (shell, file, MCP, network), subagents, file-history backups, identities and IOCs. Output is CSV / Markdown for timeline work and SIEM import.

- Python 3.8+, standard library only. No install step.
- Tested via Claude Code 2.1.337 (VisualStudio Integration but also Claude-Desktop Bundled etc.)
- Tested with: Windows Client (10/11) - Data
- Read-only: input files are opened read-only and hashed before parsing.
- Works with the CLI, VS Code extension and headless (`claude -p` / SDK) transcript formats.
- Made via AI Claude Slop&Vibecoding - use with caution/adapt as you want/might not work in a week anymore (I hope you see the joke between needing a Claude-Forensic Tool due to Vibecodings but coding it via Vibecoding) 
- Note: there are way more artefacts (goldmine) within other Claude-Endpoint folders (particularly Claude-Desktop but thats another project)

## What Is Custom.Windows.Forensics.VQLClaudeCode.yaml
The Velociraptor Artefact YAML to be used as a CLient-Artefact. 
It is the VQL ported version of the cc_forensics.py that works on pure VQL (not python scripts) and also does the pulling of the artefacts per host.

## Artifacts on the host
Pull the following folders or files from the host to be analysed:
| Artifact | Windows path | Content |
|---|---|---|
| Session transcripts | `%USERPROFILE%\.claude\projects\<project>\<sessionId>.jsonl` | Full conversation, tool calls + results, identity, environment |
| Subagent transcripts | `...\<project>\<sessionId>\subagents\agent-<id>.jsonl` + `.meta.json` | Subagent conversation, type, model, parent tool call |
| Prompt history | `%USERPROFILE%\.claude\history.jsonl` | Interactive prompts only, all projects |
| File backups | `%USERPROFILE%\.claude\file-history\<sessionId>\<hash>@v<n>` | Pre-edit file versions (Edit/Write only) |

`<project>` is the working directory path with separators replaced by `-`, e.g. `C--Users-alice-Desktop-MyProj`.
On Linux/macOS the root is `~/.claude/`.

## Usage

```powershell
python cc_forensics.py --project "$env:USERPROFILE\.claude\projects\<project>" `
                       --history "$env:USERPROFILE\.claude\history.jsonl" `
                       --file-history "$env:USERPROFILE\.claude\file-history" `
                       --out .\case01
```

| Argument | Required | Description |
|---|---|---|
| `--project` | yes | Project folder; walked recursively (sessions + subagents) |
| `--history` | no | `history.jsonl` |
| `--file-history` | no | `file-history` folder; maps backup files on disk to original paths |
| `--out` | no | Output folder (default `cc_forensics_out`) |

Run once per project folder. Work on a collected copy, not the live profile.

## Output

| File | Content |
|---|---|
| `report.md` | Summary, findings, identities, per-session table |
| `manifest.csv` | SHA-256, size, mtime, ctime of every input file (chain of custody) |
| `sessions.csv` | Per session: time range, cwd, entrypoint, version, OS, email, account/org UUID, auth method, models, permission mode, parent session, tools used, cost, errors |
| `prompts.csv` | All prompts: transcript, `history.jsonl`, queued/headless, subagent tasks. `also_in` shows duplicate sources |
| `tool_calls.csv` | Every tool call: input, command, stdout/stderr, `is_error`, permission decision, sandboxed, **root prompt** |
| `tool_calls.jsonl` | Same, untruncated (CSV cells are capped at 32,000 chars for Excel) |
| `mcp_calls.csv` | MCP, server-side, network (WebFetch/WebSearch) and scheduling/remote tool calls |
| `file_ops.csv` | Write/Edit/Read, file-history versions with expected backup name, externally edited files, backups on disk |
| `subagents.csv` | Subagents from `meta.json`, linked to the spawning `Agent` call and the human prompt |
| `capabilities.csv` | Tools, MCP servers, skills/plugins and agent types *available* to the model |
| `iocs.csv` | URLs, domains, IPs, UNC paths from prompts, tool inputs and outputs |
| `timeline.csv` | All events across all sessions, UTC-sorted, with `file:line` source reference |
| `conversations\<sessionId>.md` | Readable transcript per session, subagents inline |
| `parse_errors.csv` | Unparseable lines (truncation / tampering indicator) |



## Limitations

- **Transcripts are plain text.** No integrity protection; anyone with user access can edit or delete them. Correlate with endpoint telemetry (Sysmon 1, Security 4688, PowerShell 4104) and, if available, Anthropic server-side records via account/bridge IDs.
- **`history.jsonl` is incomplete by design.** Headless prompts are not recorded there.
- **File-history covers Edit/Write only.** Changes made through shell commands (`Remove-Item`, `Move-Item`, ...) are visible in `tool_calls.csv` but have no backup.
- **Thinking blocks** are empty in recent versions (signature only).
- **Assistant text is model output**, not ground truth. Rely on tool calls and results.
- **IOC extraction is regex-based** on common TLDs; expect some false positives.
- **Record schema changes between versions.** Unknown record types are ignored, not fatal; check `timeline.csv` coverage against `manifest.csv` when analysing a new version.

