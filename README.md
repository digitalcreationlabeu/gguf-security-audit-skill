# GGUF Security Audit Skill


Offline security audit skill for **GGUF model files**. It performs static checks before you load a model.


## What it checks


- Suspicious metadata keys/values
- Dangerous chat template tokens/patterns
- Oversized or abnormal tensor shapes
- Embedded payload markers / suspicious strings
- Basic structural sanity of the GGUF file


## Output


A clear report with:
- Verdict: `NO_KNOWN_ISSUES` / `WARN` / `HIGH_RISK` / `ERROR`
- Evidence for each finding (path + snippet/indicators)
- **Coverage scope**: what was checked, what was incomplete, and what was NOT checked
- Verdict scope note: *no known indicators in checked scope is not proof of safety*


## Safety model


- **Offline only** (no network access)
- **No model execution** (static inspection)
- Designed as a pre-load safety check


## Files


- `SKILL.md` — skill instructions
- `scripts/gguf_audit.py` — audit script

## Download / info
https://digitalcreationlab.eu
