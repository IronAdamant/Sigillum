# Wiring Sigillum into Mem-Harness

Status: built through Mem-Harness 0.8 (steps 1 to 5 below); the follow-up
round (step 6: Sigillum 0.3.0, CoordinationHub 1.6.0, Mem-Harness 0.9.0) is
specified here, 2026-12-06. Decided by Claude under the owner's delegation;
build order at the end. Repos: Sigillum, CoordinationHub, Libellus, Relatum,
Mem-Harness.

## Goal

Four questions any agent, alone or in a swarm under a main agent, must be able
to answer from tools rather than memory:

| Question | Answered by |
|---|---|
| Has it drifted since I was given it? | a stamp |
| Is the work actually done? | a "done" record whose delivered files carry stamps |
| Whose is it? | the owner recorded with it |
| Where is the work? | a pointer to where it lives, listable by owner and state |

Plus the plan-state rule from the 2026-12-05 decision: work marked paused or
superseded cannot be resumed, as a hard gate, not a hint.

## Rule 1: standalone first, harness extra

Every tool works alone exactly as it does today. Extra wiring switches on only
when the harness is detected: `MEM_HARNESS=1`, which Mem-Harness sets for every
server and command it starts. Nothing in this document makes a tool depend on
another tool being installed.

## Rule 2: one hashing implementation, copied without drift

The tools are std-only with zero crates, so they cannot depend on the Sigillum
crate. Instead:

- Sigillum keeps its whole core (SHA-256, c1, stamps) in **one self-contained
  file**, `src/sigillum_core.rs`, with no imports outside `std`.
- A tool that needs stamps copies that file verbatim (as Libellus and Relatum
  already share `json.rs`).
- The copy cannot drift silently: each tool's tests (a) assert the copy's own
  `sha256-c1` stamp equals the stamp of `src/sigillum_core.rs` in the Sigillum release
  it came from, and (b) run Sigillum's `conformance/vectors.json`.
- CoordinationHub's private SHA-256 (`hooks.rs`) moves to the copy. Trammel's
  own hash stays: it hashes canonical JSON for its own ids, not content stamps.

## Rule 3: one registry, owned by CoordinationHub

The registry is a new CoordinationHub tool group, `seals`, stored in its
existing journal. An entry, a **seal**:

| Field | Meaning |
|---|---|
| `ref` | where the thing lives: `<tool>:<reference>`, the pointer syntax Libellus evidence already uses: `libellus:main/retry-q`, `relatum:net/retry-decision`, `file:src/net/client.rs`, `plan:objective` |
| `stamp` | its current Sigillum stamp |
| `owner` | the agent that sealed it (`main`, or a sub-agent's harness name) |
| `state` | `open`, `done` or `superseded` |
| `replaced_by` | the ref that replaces it, required when `superseded` |
| `delivers` | for `done`: the refs and stamps of what was delivered (`file:src/x.rs@sha256-c1:...`). Required, so "done" is always checkable |
| `updated` | time of the last change |

Tools (`hub_` prefix inside the harness):

- `seal_put`: create or update seals (batch). Only the owner, an ancestor of
  the owner in the hub's lineage, or `main` may change a seal. `expect` makes
  it compare-and-set, so two agents never silently overwrite each other.
- `seal_check`: give refs and the stamps you hold (batch). Each answer is
  `current`, `stale` (with the current stamp and who changed it), `superseded`
  (with `replaced_by`) or `unknown`. For a `file:` ref with no stamp given, the
  hub hashes the file itself.
- `seal_ls`: list seals by owner, state or ref prefix. This is "where is the
  work": everything open, by whom, where.

The hub reads only `file:` refs itself. For `libellus:` and `relatum:` refs the
stamp is supplied by the tool that owns that content: the hub never reaches
into another tool's store.

## Rule 4: plan state in CoordinationHub, gated

Plan state is seals with `plan:` refs, kept by three tools:

- `plan_set`: the current objective and the single next step.
- `plan_supersede`: mark an area paused or superseded: `paths` (globs), a
  reason, and `replaced_by`. Recorded as `plan:superseded/<slug>`.
- `plan_get`: objective, next step, superseded list, and one **plan stamp**
  over all of it (Sigillum c1 of the canonical plan text).

The gate:

- The hub's PreToolUse decision for Write, Edit, MultiEdit and NotebookEdit
  (it already denies writes to files another agent has locked) also denies a
  write under a superseded area: "paused: do not resume; replaced by X".
- `acquire_lock` on such a path is refused the same way.
- Pre-flight restate: a sub-agent's brief carries the plan stamp. Before acting
  it calls `plan_get`. If the stamp it was briefed with is not current, the
  plan changed after it was briefed: it stops and re-reads.

## Rule 5: keep what you do not recognise

Every tool keeps frontmatter keys and record fields it does not recognise:
it reads past them, preserves them unchanged when it rewrites the note or
record, and reports them as a warning (lint, doctor, check), never an error.
So a new field written by one tool never forces every other writer to
upgrade at the same moment. A field a tool *does* know but finds malformed
is still an error. (Libellus 1.5 broke this rule by rejecting `stamp`; that
is why 1.6 had to ship to every writer together. From now on it does not
recur.)

## Per tool

### Sigillum (standalone)

- `src/sigillum_core.rs` as the single embeddable file; `docs/EMBEDDING.md` says how to
  copy and test it. `sigillum embed-check FILE` (0.3.0) says whether a copy
  is the latest released core, and a weekly workflow in Sigillum checks the
  copies in CoordinationHub, Libellus and Relatum.
- No registry here. Sigillum stays stateless.
- Manifests (0.3.0, SPEC.md section 9): one stamp per file of a set and one
  stamp for the whole set, so a `done` seal can deliver many files as one
  `file:<manifest>@<stamp>`.

### Libellus (useful alone)

- New frontmatter field `stamp`: the c1 stamp of the note file with the `stamp`
  line itself removed. Written on create, resolve and promote (the owner's own
  legitimate changes).
- `libellus_get` and `libellus_ls` report `drifted: true` when the file no
  longer matches its stamp, meaning it was changed outside Libellus. Notes
  without `stamp` (older notes) are read as before and gain one on their next
  write.
- `libellus_promote` writes `source: libellus:<agent>/<id>` and the stamp into
  the Relatum note, so the promoted copy says where it came from and what it
  was.

### Relatum (useful alone)

- `relatum_get` and `relatum_ls` return each note's current stamp, computed
  from the file (no stored field needed: the file is the truth).
- `relatum_get` takes `expect` (a stamp). A different current stamp returns the
  note plus `changed_since_brief: true`, so a child knows the note was edited
  after its brief was written.
- Briefs may pin notes: `Read first: net/retry-decision@sha256-c1:...`.
- `source` and `stamp` become known frontmatter keys (written by promote).

### Mem-Harness (the wiring, only when it runs)

- **Gate**: install a PreToolUse hook for Write, Edit, MultiEdit and
  NotebookEdit that asks CoordinationHub and passes its deny through. Today no
  PreToolUse hook is installed, so the hub's existing lock gate never fires.
- **Registry feed**: after a successful `libellus_note`, `libellus_resolve`,
  `libellus_promote`, `relatum_new`, `relatum_edit` or `relatum_supersede`, the
  proxy records the seal in the hub (`seal_put` with the ref and stamp the
  tool returned, owner = calling agent). The tools stay separate; the harness
  is the integrator.
- **Brief**: a "Plan (CoordinationHub)" section: objective, next step,
  superseded areas with what replaced them, and the plan stamp. Sub-agents
  get the pre-flight restate instruction.
- **Hand-back**: the existing Stop gate that asks a builder sub-agent for
  claims also accepts a `done` seal with `delivers`, and asks for one when the
  sub-agent edited files and recorded neither.
- **Where is the work**: `harness_brief` gains an "Open work" line from
  `coordinationhub seals --state open` (0.9.0, below).
- **Sigillum as a backend**: agents can hash, verify and build manifests
  through the harness (0.9.0, below).

## Decided

- Stamp storage in Libellus: frontmatter `stamp`, covering the file minus that
  line. Relatum: computed on read, not stored.
- Identity across promotion: the Relatum note gets a new id (as today) and
  records `source: libellus:<agent>/<id>`; both are seals, linked by `source`.
- "Everything" means: Libellus notes, Relatum notes, plan state, and delivered
  files named in a `done` seal. Not every file in the repo: Wikifier and git
  already track file history, and sealing every file would be noise.
- Repo 12 is the Run Broker (context trimming), a separate project the owner
  will build later; it is not a span-hashing summary tree and has no code yet.
  It is out of this plan. If it hashes anything, it embeds Sigillum's core.
- Priority: the plan-state gate (CoordinationHub plus the Mem-Harness
  PreToolUse hook) comes first among the in-harness parts. A sub-agent
  resuming superseded work is the drift that has already cost hours.

## Interfaces (exact)

These are the contracts between the repos. Each repo's own docs restate its
part; a change here is a change to all of them.

### CoordinationHub: group `seals`

New eighth tool group `seals` (all six tools), on by default like the others.
Table `seals` in the journal, keyed by `ref`:
`ref, stamp, owner, state, replaced_by?, delivers[], text?, paths[],
reason?, created_at, updated_at, updated_by`.

- `seal_put {agent_id, items:[{ref, stamp, state?, replaced_by?, delivers?,
  expect?}]}` -> `{"sealed":[{ref, stamp, state, owner}]}`.
  - `ref` is `<tool>:<reference>`: tool a slug, reference at most 200 chars,
    no whitespace. `plan:` refs are refused here (plan tools only).
  - `stamp` must parse as a Sigillum stamp (embedded core).
  - New ref: owner = `agent_id`. Existing ref: only its owner, an ancestor of
    the owner (hub lineage) or a root agent may change it; anyone else gets an
    error naming the owner.
  - `expect`: when given, the stored stamp must equal it, else error with the
    current stamp (compare-and-set).
  - `state` `open` (default), `done` or `superseded`. `superseded` needs
    `replaced_by` (a ref). `done` needs `delivers`: a non-empty list of
    `<ref>@<stamp>`. Each `file:` deliverable is hashed now and must match,
    else error naming the file and its actual stamp.
  - All items are checked first; one bad item writes none.
- `seal_check {items:[{ref, stamp?}]}` ->
  `{"results":[{ref, status, stamp?, owner?, state?, replaced_by?,
  updated_by?, delivers_changed?}]}`, `status` one of `current`, `stale`,
  `superseded`, `unknown`. A `file:` ref with no `stamp` is hashed by the hub
  and compared with the seal. For a `done` seal, `delivers_changed` lists
  `file:` deliverables whose current stamp differs (omitted when none).
- `seal_ls {owner?, state?, prefix?, limit?}` -> `{"seals":[...], "more"?}`,
  newest first, default limit 200.
- `plan_set {agent_id, objective?, next_step?, expect?}` ->
  `plan_get` reply. Only a root agent (no parent in lineage) may call it.
  `expect` is a plan stamp (compare-and-set).
- `plan_supersede {agent_id, slug, paths?, replaced_by?, reason?, lift?,
  expect?}` -> `plan_get` reply. Root agents only. Marks the area
  `plan:superseded/<slug>`: `paths` are project-relative globs (`*` within a
  segment, `**` across segments, `?` one char), `replaced_by` and `reason`
  required. `lift: true` removes the mark.
- `plan_get {}` -> `{"objective", "next_step", "superseded":[{slug, paths,
  replaced_by, reason, owner, updated_at}], "plan_stamp", "updated_at"}`.
  `plan_stamp` is the `sha256-c1` stamp of the canonical plan text:
  `objective: <text>\nnext: <text>\n` then one line per superseded slug in
  slug order, `superseded <slug>: paths=<p1>,<p2>; replaced_by=<ref>;
  reason=<text>\n`.

Gate:

- `acquire_lock` on a path under a superseded area is refused:
  `{"acquired": false, "superseded": "<slug>", "replaced_by", "reason",
  "error": "paused: do not resume; replaced by <ref> (<reason>)"}`. So the
  hub's own PreToolUse hook denies such writes with no further change.
- New command `coordinationhub gate PATH --agent-id AGENT [--json]`: changes
  nothing (no lock taken, no agent registered). Exit 0 allow; exit 1 deny with
  the reason on stdout (JSON `{"allow": false, "reason", "superseded"?,
  "locked_by"?}` with `--json`). Denies a superseded path, or a path locked
  by another agent. Used by the Mem-Harness PreToolUse hook.
- A root agent is one the hub has registered with no parent. An agent id the
  hub has never seen is not root: it cannot change plan state or other
  agents' seals. (So Mem-Harness registers `main` before any `plan_set`.)
- A glob also covers everything below a folder it matches: superseding
  `src/old` gates `src/old/x.rs`. Paths outside the project root never match.
- The gate is checked before anything else in `acquire_lock`, including
  `force` and re-taking one's own lock. The hook handles Write, Edit,
  MultiEdit and NotebookEdit (`notebook_path`).
- `seal_check` needs a stamp for every ref except `file:` and `plan:` refs:
  the hub never reads another tool's store.
- Plan text fields and globs are one line; globs may not contain `,` or `;`
  (they would make the canonical plan text ambiguous).
- `gate` is dispatched like `hook` and `ready` (before the argument parser),
  so the command-line goldens do not change.
- **Which plan a path is checked against.** A write is checked against the
  plan of the repository the *file* lives in, not the repository the session
  started in: the nearest folder above the file that holds `.git` (a folder,
  or a file as in a linked worktree), or the session's project when there is
  none. `gate` takes the path, finds that root, and opens that root's hub
  store. So a session started in repo A that edits a file in repo B is still
  stopped by B's superseded areas. Globs are matched relative to that root.

`coordinationhub seals` (1.6.0): the registry from the command line,
read-only, for hooks and scripts that should not speak MCP:

```
coordinationhub seals [--json] [--owner A] [--state open|done|superseded]
                      [--prefix P] [--limit N] [--storage-dir D] [--project-root R]
```

- Prints exactly the `seal_ls` reply for those filters (`--json`: the reply
  as one line; without it, one line per seal: ref, state, owner, stamp).
- With no store yet it prints `{"seals":[]}` (or nothing) and exits 0: no
  store means no seals, not an error. It never creates the store.
- Dispatched like `gate` and `plan` (before the argument parser), so the
  command-line goldens do not change. Unknown flags are errors (exit 2).
- The private SHA-256 in `hooks.rs` is replaced by the embedded core
  (`src/sigillum_core.rs`, copied per docs/EMBEDDING.md).

### Libellus

- Frontmatter key `stamp` (optional on read, always written): the `sha256-c1`
  stamp of the note file text with the `stamp:` line removed. Written by
  note, resolve and promote; the `promoted` update re-stamps.
- `libellus_get`, `libellus_ls` (and their CLI): each note gains
  `"stamp"` (the stored one) and `"drifted": true` when the file no longer
  matches it. Notes without `stamp` are read as before, without `drifted`.
- `libellus_note` and `libellus_resolve` replies include each note's `ref`
  (`libellus:<agent>/<id>`) and `stamp`. `libellus_promote`'s reply includes
  the Relatum `ref` (`relatum:<id>`) and that note's computed stamp.
- `libellus check` and doctor report drifted notes (a warning, not an error).
- Promote writes `source: libellus:<agent>/<id>` and `source_stamp` into the
  Relatum note's frontmatter. `source_stamp` is the Libellus note's stamp
  *after* promotion (with `promoted` set), because promotion itself rewrites
  the Libellus note; a pre-promotion stamp would never match again.
- A stored stamp must be `sha256-c1`; any other scheme is an error naming the
  file. `stamp` is always the last frontmatter line when Libellus writes it.
- Libellus 1.5 rejects a note with `stamp` (unknown keys are errors): upgrade
  every writer to 1.6 together.

### Relatum

- Each note's stamp is computed on read: the `sha256-c1` stamp of the whole
  note file. Not stored.
- `relatum_get` and `relatum_ls` return `"stamp"` per note (`ls` only when it
  already reads the file, i.e. with `include_bodies`).
- `relatum_get` takes `expect` (a stamp): the reply gains
  `"changed_since_brief": true` and `"expected"` when the current stamp
  differs. A malformed or unknown-scheme `expect` is an error.
- `relatum_new`, `relatum_edit`, `relatum_supersede` and `relatum_append`
  replies include `written: [{ref, stamp}]`, one entry per note file written
  (a supersede or batch writes several).
- `expect` applies to one id; `id@stamp` pins per id. The stamp compared is
  the note returned at the end of a superseded chain. Only `sha256-c1` is
  accepted (a note's stamp is always c1).
- `source` and `source_stamp` are known frontmatter keys (no lint error).
- Brief syntax: a Read-first id may carry `@<stamp>`; `relatum_get` accepts
  `id@stamp` as id plus `expect`.

### Mem-Harness (built last, against the above)

- On session start, `main` registers with the hub with no parent, so it is a
  root agent and may set the plan.
- PreToolUse for `Write|Edit|MultiEdit|NotebookEdit` runs
  `coordinationhub gate <path> --agent-id <harness identity> --json` and
  turns a deny into `permissionDecision: deny` with the reason.
- After a successful Libellus or Relatum write through the proxy, the proxy
  calls `hub_seal_put` for every object in the reply that has both `ref` and
  `stamp` (Libellus: top level, `notes[]`, or resolve rows; Relatum:
  `written[]`, one entry per file written, new notes first). Shape-agnostic on
  purpose, so neither tool's reply has to change for the harness.
- Brief: a "Plan (CoordinationHub)" section from `plan_get`.

Follow-up, Mem-Harness 0.9.0 (needs CoordinationHub 1.6.0):

- **Hand-back Stop check**: a builder sub-agent may stop when it recorded a
  claim, or when `coordinationhub seals --json --owner <that sub-agent>
  --state done` lists at least one seal (a `done` seal always has checked
  `delivers`). A `done` seal owned by another agent does not count.
- **Brief "Open work" line**: from `coordinationhub seals --json --state
  open`: the count of open seals and up to 5 of them as `ref (owner)`, newest
  first, for example `Open work: 7 open seals: file:src/a.rs (main),
  libellus:main/retry-q (builder-2), ... and 2 more`. No line when there are
  none, or no store.
- **Sigillum backend**: Sigillum is a Mem-Harness backend: stdio MCP
  (`sigillum mcp` or `sigillum-mcp`), no store (no storage setting, nothing
  in `git_exclude`), `ready` command `sigillum ready --json` with `since`
  0.3.0 (always `ready: true`, state `ready`). Agents get
  `sigillum_hash`, `sigillum_verify`, `sigillum_canonicalise`,
  `sigillum_manifest` and `sigillum_verify_manifest`, all read-only. A
  `done` seal can deliver a manifest: write the manifest to a file, then
  `delivers: ["file:<manifest path>@<manifest stamp>"]`; the hub hashes that
  file like any other deliverable, and `sigillum verify --manifest` checks
  every file it lists.
- **Git exclude block in a linked worktree**: in a linked worktree `.git` is
  a file, and git reads `info/exclude` from the common git dir shared by all
  worktrees (`git rev-parse --git-common-dir`), not from the worktree's own
  git dir. Mem-Harness writes its exclude block there, and the brief says so
  once ("git exclude block written to the shared <common dir>/info/exclude;
  it applies to every worktree of this repo"), on the session that first
  writes it.

## Build order

1. Sigillum 0.2: `src/sigillum_core.rs`, `docs/EMBEDDING.md`, CI on `actions/checkout@v5`.
2. CoordinationHub: embed core, `seals` group, plan tools, the gate in its hook.
3. Libellus: `stamp`, drift report, promote carries `source` and `stamp`.
4. Relatum: computed stamps, `expect`, `source`/`stamp` keys.
5. Mem-Harness: PreToolUse gate, registry feed, plan brief, hand-back seals.
6. Follow-up round:
   1. Sigillum 0.3.0: `ready`, manifests (SPEC.md section 9, CLI and MCP),
      `embed-check` and the weekly embedded-copies workflow, raw streaming.
      The core file is unchanged (same stamp as 0.2.0), so no copy needs
      updating.
   2. CoordinationHub 1.6.0: `seals` CLI; the gate checks the plan of the
      repo the file lives in.
   3. Libellus and Relatum: keep unknown frontmatter keys (Rule 5), if
      either still rejects them.
   4. Mem-Harness 0.9.0: hand-back accepts the sub-agent's own `done` seal,
      "Open work" brief line, Sigillum backend, worktree git exclude.

Each step is a pull request on its repo with its own tests, merged and
released before the next step that depends on it.
