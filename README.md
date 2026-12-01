# Exposure Case Builder

Turns a Tenable Vulnerability Management export into ranked **cases** (what is risky) and **fix packages** (what to do and what it clears), so a security analyst can see the most important work first and hand engineers exactly what they need. A deterministic Python engine does the clustering, scoring and evidence collection; a small stdio MCP server and a Claude Code skill let Claude write the cited narrative; the human analyst makes and records the decision. Every case and package exports as Markdown (tickets), CSV (full host and action lists) and JSON (tools).

Version 0.1.0. MIT licensed.

## Purpose

An analyst should not have to combine dozens of per-asset reports to learn which problems matter, and the people who fix things should not have to decode a risk report. This tool answers two questions:

- **For the security team:** what is risky, and why does it rank where it does?
- **For engineers:** what do I do, what does it clear, and on which hosts?

Output is evidence and facts, not verdicts, and nothing in it recommends action against a person. Every number traces to source finding IDs. Scoring is a fixed weighted sum with the component breakdown shown for every case; there is no machine learning. The score is a transparent ordering heuristic, not a measure of risk. The design is in `docs/architecture.md`.

## What you get

On the committed sample (154 hosts, 1,125 findings of fake, masked tenant data), one load produces:

| | |
|---|---|
| Active findings | 1,087 (32 critical, 125 high; 24 on the CISA KEV list) |
| Cases | 43: 42 single-vulnerability threats and 1 patch-family backlog |
| Fix packages | 33: 6 patches and 27 configuration changes |
| Top fix package | OpenSSH (patch): 10 Tenable actions, 194 findings, 21 hosts, score 74.8 |

The start of that package's Markdown handoff, exactly as `export` returns it (the action table continues with six more rows, then the impact, affected hosts, references, the cases it relieves and the source records):

```markdown
# Fix: openbsd:openssh (patch)

Package `fix:openbsd-openssh:patch` · priority #1 (score 74.8/100) · data as of 2026-11-02

**Why it ranks here:** exploited by malware (25 of 25 points for exploit); worst active severity: high (22 of 30 points for severity); 21 of 154 hosts affected (9 of 15 points for breadth).

**Coverage order:** step 1. Applying every listed action here and in each earlier step brings 8 more hosts to zero urgent findings, 8 of 67 in all. Urgent means critical, on the CISA KEV list, exploited by malware or with a public exploit. This is a heuristic order, not the shortest plan, and it counts only what is in this export.

## What to do

Fix text is Tenable-provided. Tenable's data does not state that one update supersedes another, so each action is listed separately, and the totals are contained in the package, not cleared by a single action.

| Action (Tenable solution) | Vulnerabilities | Hosts | Worst severity | Fleet criticals this action alone clears |
| --- | ---: | ---: | --- | ---: |
| Upgrade to OpenSSH version 10.4 or later. | 1 | 21 | high | – |
| Upgrade to OpenSSH version 10.5 or later. | 1 | 21 | medium | – |
| Upgrade to OpenSSH version 10.6 or later. | 1 | 21 | high | – |
| Upgrade to OpenSSH version 10.3 or later. | 1 | 20 | high | – |
```

Each row says what that action alone affects. The package's totals are what it contains across all ten, and the tool never claims one upgrade covers the others. The same package exports as CSV (every host and every action) and JSON for tools.

## Prerequisites

- Python 3.11 or newer and [`uv`](https://docs.astral.sh/uv/)
- Claude Code, for the MCP server and the `/exposure-case` skill
- To fetch your own data: a Tenable Vulnerability Management (cloud.tenable.com) read-only API key pair in `TENABLE_ACCESS_KEY` and `TENABLE_SECRET_KEY`. You do not need one to try the tool on the committed sample.

## How to run

```bash
uv sync --frozen    # exact versions from uv.lock
uv run pytest        # confirms the install; the contract tests start the real server on the sample
```

Try it on the committed sample (fake, masked tenant data; no Tenable account needed):

```bash
export EXPOSURE_CASE_DATA="$PWD/data/sample"
uv run python -m exposure_case.server      # stdio MCP server; normally started by Claude Code
```

Register it with Claude Code (this edits your Claude config, so you run it yourself; check `claude mcp add --help` if your version orders the flags differently):

```bash
claude mcp add exposure-case --env EXPOSURE_CASE_DATA=<absolute path to data/sample> -- uv run --directory <absolute path to this repo> python -m exposure_case.server
```

Then copy `skills/exposure-case` into your Claude skills folder and ask Claude to *"triage the exposure data"*. In Claude Code, leave the `export` and `record_disposition` tools on **ask** (see Security notes). To make that explicit, add this to `.claude/settings.json` (or your user settings), and never put these two tools on an allow list (the names assume the server was registered as `exposure-case`, as above):

```json
{
  "permissions": {
    "ask": ["mcp__exposure-case__export", "mcp__exposure-case__record_disposition"]
  }
}
```

The server speaks MCP protocol revision 2026-07-28 (the `mcp` 2.3.0 SDK) over stdio.

With your own data, fetch an export first. This is the project's only outbound network call:

```bash
export TENABLE_UA_VENDOR="<your company or team name>"   # identifies your integration to Tenable
uv run python scripts/fetch_tenable.py --out data/raw/<name>
```

and point `EXPOSURE_CASE_DATA` at `data/raw/<name>`. `playbooks/exposure-case-playbook.md` walks through setup, a triage session, how to read the numbers, and troubleshooting.

**MCP tools.** Read-only: `fleet_summary`, `case_queue` (single-vulnerability *threats* and patch *backlogs* as two lists, so backlogs cannot bury threats), `fix_queue` (ranked by score, or `order="coverage"` for a greedy heuristic order by hosts newly brought to zero urgent findings), `case_file`, `fix_package`, and `findings` (the real finding IDs behind a case or package, to cite; package answers repeat the no-supersession note), and `trend_diff` (what changed since an earlier saved pull; see below). Local writes, each needing `confirm=true`: `export` with `write=true`, and `record_disposition`. No tool accepts a file path.

Optional settings (absolute paths only; relative ones are rejected so output never lands in whatever directory the server happened to start in): `EXPOSURE_CASE_EXPORTS` (default `~/.exposure-case/exports`) and `EXPOSURE_CASE_DISPOSITIONS` (default `~/.exposure-case/dispositions.jsonl`). The disposition log is single-writer: run one server per log. Nothing is deleted automatically: exports and the log hold hostnames and IPs from your tenant, so remove `~/.exposure-case/` (or your configured locations) when you no longer need them. The fetch script retries throttled or temporarily unavailable answers (HTTP 429, 502, 503, 504) up to 5 times with capped backoff, and never repeats the job-creating request after a server error.

**Trend diff (optional).** Set `EXPOSURE_CASE_BASELINE` to an absolute path of an earlier saved export (same layout as `EXPOSURE_CASE_DATA`) and restart the server. `trend_diff` then reports new, newly visible, fixed-as-recorded, reopened, not-seen and severity-changed findings, with the host overlap beside every count. It is read-only and compares two saved folders; nothing is fetched. A finding that is missing from the later export is **not** reported as fixed, because Tenable recorded no fix. Whether Tenable's finding ids stay the same between pulls is not documented; the answer includes counters that show any sign they do not. To try it offline, `python scripts/make_baseline.py data/sample <new-dir>` writes a clearly labelled **synthetic** earlier pull from the sample (not a real one, not for committing).

## Outputs

Two views of the same findings, linked both ways (every active finding is in exactly one case and exactly one fix package):

- **Case file (security team).** Rank and score with a per-component breakdown, summary facts, the fix packages that address it, top vulnerabilities with CVEs, affected hosts, a timeline, limitations, and an empty disposition slot. Exports: `<case>.md`, `<case>.json`, `<case>-hosts.csv`.
- **Fix package (engineers).** What to do (Tenable's own solution text, one row per distinct action with what each clears), the impact contained in the package, affected hosts, CVEs and advisory links, and the cases it relieves. Exports: `<package>.md` for tickets (hosts and actions capped, with a pointer to the full lists), `<package>.json` (complete), `<package>-hosts.csv` and `<package>-actions.csv` (complete).

A package's totals are what it **contains** across several distinct actions. Only each action's own row says what that action alone clears, and Tenable's data does not say that one update replaces another, so the tool never claims it.

Exports are deterministic (no wall-clock time) and written only on request with `confirm=true`, to a fixed directory. Tenable-supplied text is neutralized: spreadsheet formulas in CSV cells are prefixed with an apostrophe (CSV files carry a UTF-8 BOM so Excel reads non-ASCII), Markdown markup is escaped so no tag, link or image can form, advisory URLs are shown as text rather than links, and invisible or bidirectional-override characters are removed. **Markdown is the supported target.** Other markups (Slack, Jira) need their own escaping; use the JSON, which is the exact unescaped copy, as the source for those. Files are written atomically, with a short hash in each file name so two items never overwrite each other; exporting the same item again replaces its files. Tool answers are capped so one call cannot flood the model's context (lists hold the first 25 or so, with a `_total` beside them, and long Tenable text is shortened); the exports are complete.

Dispositions (`assigned`, `risk-accepted`, `false-positive`, `needs-info`) are one appended JSON line each in a local log (capped at 5 MB); the latest entry per item wins. The analyst name is free text, so the log is a worklog, not an audit trail.

## Known limitations

These are the limitations that matter most when using the tool. The full list, with the figures behind each, is in `docs/LIMITATIONS.md`.

- **The ranking is a judgment, not a validated model.** The weights are documented and adjustable in `scoring.py`, but nothing tests them against real outcomes. The score orders the work; it does not measure risk.
- **Fix grouping is heuristic.** A package is a product (the first CPE) plus a fix type read from Tenable's solution text. When a product has a run of updates that a human can see are cumulative (for example "Upgrade to OpenSSH 10.3 or later" through "10.6 or later"), each is listed as given; the tool never claims that one replaces another.
- **The coverage order is a heuristic.** One step can hold many updates, "cleared" means no urgent finding left in the export (not that a host is secure), and the order is not the shortest plan.
- **The trend diff is unproven across real pulls.** Whether Tenable's finding ids stay the same between pulls is undocumented and untested here. A finding missing from the later export is reported as not seen, never as fixed.
- **Narratives are Claude's.** The engine is deterministic; the narrative Claude writes from it is not, and it needs the analyst's review.
- **Scope.** Tenable Vulnerability Management (cloud.tenable.com) only; tested on one tenant (160 hosts, 19,437 findings). EPSS is shown beside each vulnerability but not scored, and findings of severity info are not part of any case.

## Security notes

- **`confirm=true` is a convention, not proof of consent.** The server cannot tell whether a human agreed; Claude passes the flag. The real gate is your client's tool-permission prompt, so keep `export` and `record_disposition` on **ask** and do not allow-list them (settings snippet under How to run). The flags are strict booleans, so `"true"` or `1` is refused.
- **Tool annotations are hints.** Every tool declares `readOnlyHint`/`destructiveHint`; `export` is marked destructive because writing replaces same-named files. The MCP specification tells clients to treat annotations as untrusted hints, so they are not a control.
- **Reporting a vulnerability:** see `SECURITY.md` (private reporting through GitHub, and a short threat model).
- **Tenable text is untrusted.** Plugin names, solution text, hostnames and advisory links come from outside and could contain instructions aimed at a model. The server's instructions and the skill tell Claude to treat them, and recorded disposition notes, as data, never instructions.
- **No tool accepts a file path.** The data, export and log locations are fixed when the server starts; item IDs are checked against the loaded export.
- **Secrets.** API keys are read from environment variables only, never written to disk by this project, never printed, and held in an object whose `repr` hides them. Keep them in a secret store outside the repo.

## Data flows

Every outbound destination, scope and state-changing action:

- **The engine and the MCP server make no network calls.** They read a saved export from disk. No module under `src/` directly imports a network library, and the package never loads casekit's optional `fetch` module; `tests/test_no_network.py` enforces both. (The `mcp` SDK ships HTTP transports; the server uses only stdio.)
- **`scripts/fetch_tenable.py` is the only outbound path.** It talks to `https://cloud.tenable.com` over HTTPS and nothing else, using these calls:
  - `POST /vulns/export` with `{"num_assets": 50, "filters": {"state": ["open", "reopened", "fixed"]}}`. **This creates a vulnerability export job on Tenable's side.** That is the only state change and it touches no tenant data.
  - `GET /vulns/export/{uuid}/status` and `GET /vulns/export/{uuid}/chunks/{n}`, to poll and download that job.
  - `GET /workbenches/vulnerabilities?date_range=90`, plugin-level counts used only to cross-check the export.
  - Redirects are never followed (a redirect would forward the API keys), response bodies are capped at 128 MB, and the
    export id and chunk list are validated before they become URLs or file names.
- **What is sent:** the API key pair in the `X-ApiKeys` header, the User-Agent below, and the request bodies above. Nothing from your environment beyond that.
- **Scope:** apart from creating the export job, the calls above only read data. Per Tenable's API reference for `POST /vulns/export`, the key's user needs at least the Basic [16] role (or the `VM.VM_EXPLORE.EXPORT` custom-role privilege) and Can View permission on the assets exported (Administrators are exempt from the asset check); otherwise the API returns HTTP 403. Development used a key that could not read the audit log, which is consistent with this. The workbench call was not separately checked against a minimum role.
- **User-Agent:** every request sends Tenable's standard integration header, `Integration/1.0 (VENDOR; PRODUCT; Build/VERSION)` ([Tenable's User-Agent guide](https://developer.tenable.com/docs/user-agent-header)). The vendor defaults to the project name; set `TENABLE_UA_VENDOR` to your own company or team name so Tenable can tell whose integration it is.
- **Where the fetched data goes:** `data/raw/`, which is gitignored.
- **Local writes only,** each requiring `confirm=true`: export files in `EXPOSURE_CASE_EXPORTS`, and the append-only disposition log. Nothing changes any other system.
- **The model sees tool results.** When you use the MCP server through Claude Code, case and package data (hostnames, IPs, plugin names, solution text) is sent to the model provider your client is configured for. The sample and the competition tenant are fake and masked; treat real tenant data accordingly.

## Data sources and licensing

- **Sample data:** a Tenable-provided demonstration tenant (fake, masked data). A small trimmed sample is committed in `data/sample/` (1,125 findings, 154 hosts, 50 plugins; fake and masked, with plugin output removed because it can contain personal data); full exports are never committed.
- **Code:** MIT, see `LICENSE`.
- **Dependencies (every version locked with hashes in `uv.lock`):** two runtime dependencies. `mcp==2.3.0` (MIT) speaks the Model Context Protocol over stdio. [`casekit`](https://github.com/SpookyFox9/casekit) (MIT, `>=0.9,<1`, 0.9.1 in the lock) is the same author's shared, data-source-neutral library; the engine uses its evidence and score models, text safety, decision log and export writer. casekit's only runtime dependency, `pydantic` (MIT), is one `mcp` already needs. The rest of the engine is the Python standard library. Six dev-only quality tools are pinned in `pyproject.toml`: `pytest` (MIT), `coverage` (Apache-2.0), `ruff` (MIT), `black` (MIT), `mypy` (MIT) and `bandit` (Apache-2.0).

## Development

```bash
uv sync --frozen
git config core.hooksPath .githooks   # once per clone: secret scan plus every quality gate on each commit
sh scripts/check_all.sh               # ruff, black, mypy, bandit, the standards checker, and tests with an 80% coverage gate
```

The same script runs in CI. `scripts/check_standards.py` enforces file size, function length, nesting depth, frozen dataclasses and no `print()`. Tests are marked `unit`, `integration` or `e2e` (`uv run pytest -m e2e`). Working conventions (test first, reviews, commit style) are in `CLAUDE.md`; the rules audit is in `docs/ENGINEERING_AUDIT.md`.

## Background and related work

Other tools cover parts of this ground. On the CyberAgents Exchange: Patch Shepherd, the Remediation Priority & Impact Agent and the Chokepoint Finder family. In Tenable's own product: the Solutions view, Exposure Response and Hexa AI, which need Tenable One or Lumin licensing. This project needs only a saved Vulnerability Management export. The comparison, drawn from each tool's documentation as read on 2026-11-03, and the library decisions are in `docs/PRIOR_ART.md`.
