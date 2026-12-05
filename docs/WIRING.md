# Wiring Sigillum into Mem-Harness

Status: design, 2026-12-06. Decided by Claude under the owner's delegation;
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

## Per tool

### Sigillum (standalone)

- `src/sigillum_core.rs` as the single embeddable file; `docs/EMBEDDING.md` says how to
  copy and test it.
- No registry here. Sigillum stays stateless.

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
- **Where is the work**: `harness_brief` gains an "Open work" line per owner
  from `seal_ls`.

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

## Build order

1. Sigillum 0.2: `src/sigillum_core.rs`, `docs/EMBEDDING.md`, CI on `actions/checkout@v5`.
2. CoordinationHub: embed core, `seals` group, plan tools, the gate in its hook.
3. Libellus: `stamp`, drift report, promote carries `source` and `stamp`.
4. Relatum: computed stamps, `expect`, `source`/`stamp` keys.
5. Mem-Harness: PreToolUse gate, registry feed, plan brief, hand-back seals.

Each step is a pull request on its repo with its own tests, merged and
released before the next step that depends on it.
