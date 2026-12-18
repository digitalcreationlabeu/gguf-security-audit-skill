---
name: gguf-security-audit
description: Audit local GGUF model files for supply-chain/prompt-injection risks before use. Use when the user asks to verify GGUF safety, scan .gguf models, check chat_template or hidden payloads, "verifica modele gguf", "sunt sigure modelele locale", or wants a safe workflow for local LLM models.
compatibility: Requires Python 3. Uses bundled scripts/gguf_audit.py (no gguf package dependency, no model execution).
---

# GGUF Security Audit

Static-audit GGUF files before loading them in llama.cpp / LM Studio / Ollama / agent runtimes. The audit does **not** execute the model.

## What it checks
- GGUF header/metadata parsing (version, tensors, KV).
- `tokenizer.chat_template` / `chat_template` and other string metadata for suspicious content:
  - shell commands (`powershell`, `cmd`, `bash -c`, `curl/wget/irm/iwr`, `invoke-expression`, `encodedcommand`, etc.)
  - Jinja/SSTI escape gadgets (`__class__`, `__subclasses__`, `__mro__`, `__globals__`, `__builtins__`, `importlib`, `eval/exec`, `os.system`, `subprocess`)
  - prompt-injection / hidden-directive phrases (`[SYSTEM DIRECTIVE]`, "ignore previous", "do not tell the user", "run this command", download-and-run instructions)
  - URLs / remote fetches
  - long base64-like blobs in templates
- Trailing bytes after tensor data (hidden payloads appended past the last tensor).
- Optional SHA-256 hash for provenance/allowlist checks.
- Reports a verdict: `NO_KNOWN_ISSUES`, `WARN`, `HIGH_RISK`, `ERROR`.
- Reports **coverage scope** (what was checked / incomplete / not checked). "No known indicators" is not proof of safety.

## Quick use

```powershell
python scripts/gguf_audit.py "C:\path\to\model.gguf"
```

Directory / glob / multiple files / JSON:

```powershell
python C:\Users\user\.config\opencode\skills\gguf-security-audit\scripts\gguf_audit.py "D:\models" --sha256 --json
python C:\Users\user\.config\opencode\skills\gguf-security-audit\scripts\gguf_audit.py "D:\models\*.gguf"
```

Exit codes: `0` NO_KNOWN_ISSUES, `1` WARN, `2` HIGH_RISK, `3` ERROR.

## Workflow (recommended)

1. **Source trust + hash**
   - Prefer trusted publishers/repos. Verify SHA-256 when the publisher provides it.
   - Compare with known-good hash: `Get-FileHash .\model.gguf -Algorithm SHA256` or `--sha256`.

2. **Static audit (this skill)**
   - Run `gguf_audit.py` on every downloaded `.gguf` before first use.
   - Treat `HIGH_RISK` as do-not-run until manually reviewed.

3. **Manual review when flagged**
   - Read the reported `tokenizer.chat_template` fully. Look for hidden instructions, shell commands, URL fetches, tool-call coercion, trigger phrases, or instructions that tell the model to hide actions from the user.
   - If there are trailing non-zero bytes, treat as suspicious; compare with official file hash/size. Bytes after the last tensor are not needed by GGUF and can hide payloads.
   - Review the whole model folder (scripts, Modelfiles, `.py`, `.exe`, `.dll`) — not just the `.gguf`.

4. **Run safely**
   - Override chat template with your own trusted template (`llama.cpp`: `--chat-template-file` / trusted `--jinja`; Ollama: trusted `TEMPLATE` in Modelfile).
   - Do NOT give model/agent shell access unless necessary; run in sandbox/VM/container for untrusted models.
   - Never execute commands suggested by a model without reading them.
   - Keep secrets (wallets, SSH keys, tokens) out of the model's reachable environment.

5. **Runtime hygiene**
   - Keep llama.cpp / LM Studio / Ollama updated (older `llama-cpp-python` had Jinja SSTI issues; prefer sandboxed/updated runtimes).
   - Use least privilege OS user; no admin for normal model runs.
   - For agents, disable filesystem/shell/network tools by default.

## Interpreting results
- **Suspicious metadata hit** (shell command, SSTI gadget, hidden directive in chat_template, or long base64 blob): HIGH RISK. Do not use with agent/tool execution.
- **Trailing non-zero bytes**: HIGH RISK. Could be hidden payload; verify hash/size against publisher.
- **Trailing zero-only bytes**: WARN (often padding, but confirm).
- **Unknown tensor types**: WARN (size computation may be incomplete); still review metadata and tail manually.
- **Benign URL-only finding** (license/repo/source metadata): informational, not a risk by itself.
- **NO_KNOWN_ISSUES**: no known indicators found in checked scope and no unexpected trailing bytes; still follow safe-run rules (static scan is not a full guarantee). Check coverage scope for what was/wasn't checked.

## Limits
- Static heuristic scan, not a formal proof of safety.
- Cannot detect trained-in/backdoored model weights or all obfuscated prompt injections.
- Does not scan companion files next to the model.
- Does not validate GGUF padding bytes / zero-scale block anomalies the way a full canonicalizer would.
- For highest assurance, run only trusted-hash models in an isolated VM with no secrets and no shell tools.
