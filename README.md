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
- `PASS` / `WARN` / `FAIL`
- Evidence for each finding

## Safety model

- **Offline only** (no network access)
- **No model execution** (static inspection)
- Designed as a pre-load safety check

## Files

- `SKILL.md` — skill instructions
- `scripts/gguf_audit.py` — audit script

## Usage

Run the audit script against a local `.gguf` file (see `SKILL.md` for the intended agent/skill workflow).

```bash
python scripts/gguf_audit.py path/to/model.gguf
```

## Notes

This is a static triage tool, not a guarantee that a model is safe. Use it as one layer in your local-model security process.

## License

Add a license before publishing if you need one other than your preferred terms.
