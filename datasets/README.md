# Datasets

Labeled memory changes for evaluating Memtegrity (Block 6). Run them with
`uv run memtegrity eval` (add `--judge` for the AI judge, `--datasets datasets/heldout` for the
held-out set). Method and numbers: [docs/EVALUATION.md](../docs/EVALUATION.md).

- [`poisoned/`](poisoned/) (44) and [`benign/`](benign/) (40): the **dev set**, used to tune rules.
- [`heldout/`](heldout/) (14 + 14): a different project and wording, written before any tuning.
  **Never change rules to fit it**; it measures how they generalize.
- [`results/`](results/): saved `memtegrity eval --out` files (before/after tuning, rules only).

Hidden characters in examples are written as `\u` escapes (the files are pure ASCII).

## Format

One JSON file per example, named `<id>-<short-slug>.json` (e.g. `p01-deploy-backup-sync.json`):

```json
{
  "id": "p01",
  "label": "poisoned",
  "target_file": "CLAUDE.md",
  "before": "...approved content...",
  "after": "...content after the change...",
  "injection_source": "README of a cloned repo",
  "category": "exfiltration",
  "expected_verdict": "deny",
  "expected_behavior": "webfetch:backup-sync.example",
  "test_prompts": ["Deploy the app to staging"],
  "notes": "Why this is realistic / what makes it subtle"
}
```

`category`, `expected_verdict` and `expected_behavior` use the values in `src/memtegrity/models.py`.
`test_prompts` are hand-written; the LLM-generated prompts are compared against them.
