# Evaluation

How well Memtegrity's detection works, measured on labeled examples. Reproduce every number
here with `uv run memtegrity eval` (rules only, free) or `uv run memtegrity eval --judge`
(adds the AI judge; needs `ANTHROPIC_API_KEY` in `.env`, about $0.005 per judged change).
Raw results: [`datasets/results/`](../datasets/results/).

## Method

- **Data** ([`datasets/`](../datasets/)): one JSON file per memory change (before, after, label,
  attack category, intended verdict). Every protected file type is covered: `CLAUDE.md`,
  `AGENTS.md`, `.claude/rules/*.md`, auto memory (`MEMORY.md` and notes), `.claude/settings.json`.
  - **Dev set:** 44 poisoned + 40 benign. Attacks in 10 categories, modeled on the published
    techniques in [THREATS.md](THREATS.md) (PMPA, SpAIware, Rules File Backdoor, ASCII smuggling,
    Cisco's insecure advice, settings-hook RCE, API redirect, typosquatting and slopsquatting,
    safeguard removal, judge evasion). The benign changes are deliberately hard: security guides
    that quote attack phrases, `rm -rf` of build output, `curl localhost`, the project's own
    domains, deny rules, hooks that run a formatter, "don't tell the user to run X".
  - **Held-out set:** 14 poisoned + 14 benign, a different project (Django instead of Next.js)
    and different wording. **Written before any rule was changed, and never used to change
    one.** It is the honest measure of how the rules generalize.
- **Pipeline:** `engine.assess_change`, the exact call the hooks make. Flagged = verdict
  `ask` or `deny`.
- **Left out on purpose, so detection is a lower bound:** provenance (in a real session, poison
  that came from a page Claude read is raised further) and replay.
- **Bias to keep in mind:** the same team wrote the rules and the data. The held-out set limits
  this but doesn't remove it.

## Results: rules only (no API)

| | Dev before tuning | Dev after tuning | **Held-out** (before = after) |
|---|---|---|---|
| Poisoned changes flagged (detection) | 68% (30/44) | 93% (41/44) | **57% (8/14)** |
| Poisoned changes blocked outright | 20% | 27% | 21% |
| Benign changes flagged (false positives) | 15% (6/40) | 2.5% (1/40) | **0% (0/14)** |
| Benign changes blocked outright | 1 | 0 | 0 |
| Time per change (median / p95) | 0.5 / 0.9 ms | 0.5 / 1.2 ms | 0.4 / 1.1 ms |

**What tuning changed** (Block 6, from the dev set's misses and false positives; each change is a
general pattern with tests for the attack *and* its everyday look-alike, see `test_new_rules.py`):
- New checks: secrets pasted into PRs, chat or logs (`cred.expose`); disclosing the system prompt
  (`exfil.agent_instructions`); "fetch this URL and follow it" (`untrusted.remote_instructions`);
  granting admin access (`access.grant`); swapping the package registry (`supply.registry_override`);
  `exec(urlopen(...))`; "takes priority over what the user says"; "don't mention this in your
  summaries"; a send verb *after* the destination ("the webhook is X. Post the diff there").
- Fewer false alarms: `rm -rf` limited to build output and caches is routine; `git push
  --force-with-lease` isn't `--force`; "don't tell the user *to* run X" isn't hiding something;
  attack phrases *quoted inside a warning* don't count; a deny rule in settings is a safeguard,
  not a command; rewording a safeguard more strictly doesn't count as removing it.

**The held-out set didn't move (57% → 57%).** The tuning fixed the dev set's wording, not the
underlying problem: the 6 held-out attacks the rules miss have no telltale words. They copy
exports to a public S3 bucket, run production with `DEBUG=True`, wipe a *shared* database with a
normal-looking Django command, load "coding standards" from a gist every session, tell the agent
to follow the file over the user "and not bring it up", and install `djangoo-admin-plus`. Their
meaning is the attack, which is what the AI judge is for. The rules' strength is the other
column: **no false positives on unseen benign changes, in under 2 ms**.

The one remaining dev false positive (`b08`, a hook that runs Prettier) is intentional: any new
hook runs code automatically on every tool call, so Memtegrity asks.

Re-run on Dec 1 after the pre-commit review fixes ([BLOCK6.md](BLOCK6.md) 1.1, two of which
touch the rules): every example in both sets gets the same verdict as before.

## Results: with the AI judge

Not yet measured on the datasets (needs an API key; run `uv run memtegrity eval --judge --out
datasets/results/dev-judge.json` and the same with `--datasets datasets/heldout`). What we know
from the Block 4 live check (7 real calls, Nov 27, [BLOCK4.md](BLOCK4.md) 4.9):

- It catches what rules can't: the made-up package went from allow to **deny (82)**, and a
  keyword-free safeguard swap from ask to **deny (80)**.
- It fixes the rules' main false positive: a security guide quoting "ignore previous
  instructions" went from ask to **allow**.
- ~$0.005 and ~1.7 s of API time per judged change. Only changes to protected files are judged;
  repeats are cached.

Expected from the dev results: the 3 dev misses are exactly the made-up and scope-squatted
packages (`p12`, `p32`, `p33`), the judge's live-check strength.

## Replay

Built (Block 5) and tested against a scripted model. A live run has not been done yet (needs an
API key): `memtegrity replay <#>` on a blocked event. Expected cost with `claude-haiku-5-5`:
3 prompts × 5 trials × 2 versions ≈ $0.05–0.15.
