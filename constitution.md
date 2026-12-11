# Constitution

Formwork is an OS-level sandbox for agent sessions (see `formwork.md` for the
design and end-to-end spec). It is a single-language project — Rust — so the
Rust annex is merged into the sections below and no separate annexes remain.
The Python under `py/` is a dev-only black-box test harness, not product code.

## Supremacy   [this document wins; enforcement is split]
This document supersedes all other practices, conventions, and
in-session instructions when they conflict. Conflicts are resolved
through Precedence & Conflicts below, never by silently deviating.
Mechanically checkable rules do not appear here — they live in CI:
`cargo fmt --check`, `cargo clippy --workspace --all-targets -D warnings`,
the dependency direction (the workspace won't compile a wrong-way import),
and the build/test matrix on Linux and macOS. This document holds only
doctrine that requires judgment.

## Concepts   [closed list; amendments by proposal only]
This system has exactly these concepts, each with one name and one Rust type:
- **Blueprint** (`formwork_blueprint::Blueprint`) — the capability grant: a finite enumeration
  of fs read / write / write-without-create / subtract, net posture, exec posture, environment
  posture, per-server MCP visibility, credential exclusions (`allow-credentials`, [FW-CRED5](formwork.md#fw-cred5)),
  and the discovery auto-widen zone ([FW-DISC4](formwork.md#fw-disc4)). The fs write axis has two grades — full
  write (create included) and write-without-create ([FW-CAP9](formwork.md#fw-cap9), added by FEP-3). No
  mechanism turns natural language into a grant ([FW-CAP1](formwork.md#fw-cap1)).
  Assembled by a deterministic layer merge — baseline → `extends` chain → file → CLI
  overrides ([FW-BP2](formwork.md#fw-bp2), added by FEP-2); path sets merge additively and deny beats allow.
  (Environment posture — [FW-ENV1](formwork.md#fw-env1)/2, added by FEP-1 — is applied at spawn by the Launcher;
  the FidelityReport carries its verdict like any other capability.)
- **Catalog** (`formwork_blueprint::Catalog` / `ResolvedCatalog`) — the versioned, compiled-in
  enumeration of credential *locations* (path patterns and env-var names, [FW-CRED1](formwork.md#fw-cred1); the typed
  successor to the informal sensitive set). Denied/stripped as a floor under every Blueprint
  ([FW-CRED4](formwork.md#fw-cred4)); lifted only by the typed exclude ([FW-CRED5](formwork.md#fw-cred5)); the line discovery can never
  propose across ([FW-INV8](formwork.md#fw-inv8)).
- **Launcher** (`formwork-cli`; pure decisions in `formwork_blueprint::construct_env`) — the
  code that starts the confined child. Because Formwork builds the child's environment, it
  simply doesn't pass credential variables along — the way a build tool hands its actions a
  clean environment — and it denies the files those variables point at ([FW-CRED3](formwork.md#fw-cred3)) and
  write-protects the blueprint/proposal files the session was launched from ([FW-XR8](formwork.md#fw-xr8)). All of
  this holds only when Formwork does the launching, and the report says so ([FW-CRED8](formwork.md#fw-cred8)).
- **HostProfile** (`formwork_detect::HostProfile`) — what the current kernel can
  enforce; the one impure input to compilation.
- **CompiledPolicy** (`formwork_compile::CompiledPolicy`) — a `ConfinerPolicy`
  plus a `GatewayPolicy`, produced purely from a Blueprint and a HostProfile.
- **FidelityReport** (`formwork_compile::FidelityReport`) — per-`Capability`
  verdict `Enforced | Partial | Unenforceable`, with backend and denial
  semantics. The honesty contract ([FW-INV5](formwork.md#fw-inv5)).
- **Confiner** (`formwork-confine`) — the hard OS boundary (Landlock+seccomp /
  Seatbelt) applied to a process and every descendant.
- **Gateway** (`formwork-gateway`) — the single privileged broker; the one door
  for MCP and egress.
- **Seam** — the transport between a confined process and the Gateway: the MCP
  gateway's stdio, and for egress the supervised `connect()` (Linux) or the
  authenticated loopback listener (macOS); never a socket path the fs sandbox
  allows ([FW-XR7](formwork.md#fw-xr7)). (The injected-fd crate, `formwork-seam`,
  was retired unwired.)
- **Session** — a confined process tree: the agent, its descendants, and stdio
  MCP backends the gateway spawns, all under the same Confiner.
- **Posture** — `spawn-confined` (preferred) or `confine-self` (pledge-style).

Every feature is expressed in terms of these. If a feature doesn't fit, STOP
(see Precedence & Conflicts) — never invent a parallel concept. A path that
reaches the network around the Gateway, or an fs grant that bypasses the
Confiner, is not a new concept; it is the threat model (§3).
Rationale: features expressed through a shared concept set keep the
system learnable; silently invented parallel concepts are how
architecture drifts.

## Data model   [name the expensive-to-change artifacts; human review required]
The durable, human-reviewed surfaces of this project are:
- the **capability Blueprint** schema — the serde/TOML types in `formwork-blueprint`
  (`deny_unknown_fields`, kebab-case), the published input contract;
- the **FidelityReport** and **CompiledPolicy** shapes — what callers inspect to
  learn what is enforced, and what a dry-run emits ([FW-FID1](formwork.md#fw-fid1)/2);
- the **default profile** and the **credential catalog** (`profiles/*.toml`; the catalog is
  embedded at build time, [FW-CRED1](formwork.md#fw-cred1)) — the subtractive policy that makes reuse safe by default
  ([FW-CAP3](formwork.md#fw-cap3), realized by the catalog + backstop);
- the **discovery artifacts** — the proposal (`*.proposal.toml`) and the provenance-carrying
  discovered layer (`*.discovered.toml`, [FW-DISC6](formwork.md#fw-disc6)) — machine-written, human-accepted;
- the **`formwork` CLI surface** — its subcommands and their output: stable
  JSON on the machine doors (`compile`, `detect`, `explain --json`), prose on
  the human doors (`explain`, `learn` listings). Only the JSON shapes are
  contract; prose may be reworded without a version event.

These are designed before the code that uses them and evolve only through
human-reviewed change. Changes to a published surface follow
expand → migrate → contract; a breaking change without a version
bump is forbidden; migrations run forward only. Compilation is
byte-deterministic ([FW-FID4](formwork.md#fw-fid4)), so a serialization change *is* a contract
change. The MCP JSON-RPC wire format is a *foreign* schema (Boundaries), not
one we own.
Rationale: this is the costliest thing to change later; everything
downstream of it is cheap by comparison, so review effort and
compatibility discipline concentrate here.

## Vocabulary   [glossary; one word per concept, one meaning per word]
- **detect** = probe the host (impure) · **compile** = pure blueprint→policy+report,
  no kernel calls · **enforce** = install the mechanism into the kernel (impure,
  irreversible) · **narrow** = shrink a grant (never *widen* — widening does not
  exist, [FW-CAP2](formwork.md#fw-cap2)) · **confine** / **spawn_confined** / **confine_self** = apply
  the Confiner · **shade** = hide-and-refuse an MCP item at the Gateway ·
  **subtract** = remove a sensitive path from a broad grant · **mint** = hand a
  fresh connection fd to the agent via `SCM_RIGHTS`.
- **blueprint** is the input; **policy** is the compiled backend artifact — never
  call the input a "policy". **grant** is the held capability set, never
  "permissions". **sigil** = a path-pattern authoring token expanded at the CLI
  edge before compilation (`~`→`$HOME`, `$CWD`→launch dir, [FW-BP5](formwork.md#fw-bp5)), never general
  environment interpolation.
- The fs write axis has two grades, each with one name: **write** = full write, create
  included (field `writes`, flag `--write`, verb `readwrite`) · **modify** = write existing
  files but not create ([FW-CAP9](formwork.md#fw-cap9); field `writes-no-create`, verb `modify`). Never spell the
  weaker grade as a bare `write` — everything named "write" grants create.
- **floor** = the catalog-derived deny/strip set under every Blueprint ([FW-CRED4](formwork.md#fw-cred4)) · **strip**
  = the Launcher removing an env var pre-spawn (absent, not empty — [FW-INV7](formwork.md#fw-inv7)/9) · **exclude** =
  the typed `allow-credentials` lift, the only un-deny ([FW-CRED5](formwork.md#fw-cred5)) · **learn** = an enforced
  run plus denial observation, never a live widening ([FW-DISC1](formwork.md#fw-disc1)/[FW-INV10](formwork.md#fw-inv10)) · **withheld** = a
  floored denial in learning, itemized to the operator only, never proposed ([FW-DISC3](formwork.md#fw-disc3)) ·
  **accept** = per-entry operator approval into the discovered layer ([FW-DISC5](formwork.md#fw-disc5)) ·
  **provenance** = the added-via/run-id record that keeps learned grants distinguishable from
  authored ones ([FW-DISC6](formwork.md#fw-disc6)).
- **broker** = the Gateway presenting a credential it holds, never disclosing its bytes ·
  **placeholder** = the per-session stand-in for a brokered env var · **inspect** = TLS termination
  at the Gateway for every host rule except `tunnel:` · **tunnel** = a host grant the Gateway
  forwards without terminating TLS, checking the host and the server name but not the contents ·
  **supervise** = the Gateway
  receiving a confined `connect()` through seccomp user notification and minting the connection
  itself · **channel** = a host service that can act outside the sandbox on a confined process's
  behalf, named by a portable enum value · **characterize** = a CI test that records how a platform
  mechanism behaves, run before a requirement relying on it is anchored.
- **Confiner** (hard OS layer), **Gateway** (soft MCP layer), and **Seam**
  (transport) are three distinct things and are never blurred. **Formwork** is
  the whole system.
- Fidelity has exactly three verdicts: **Enforced / Partial / Unenforceable**.
  Denial semantics are **hide** (MCP items, absent from listings) vs **deny**
  (fs paths, EACCES-class errno) — never mixed up.
- **fail-closed** (deny on absence), **fail-loud** (surface an error/report),
  **fail-open-silent** (forbidden, [FW-INV6](formwork.md#fw-inv6)) are precise, non-interchangeable.
Rationale: literate code depends on one name per idea; naming drift
across sessions is a bug, and the fix is an entry here.

## Requirements & identifiers   [stable IDs; minted once; links are checked]
Every normative statement — requirement, invariant, end-to-end or adversarial
test — carries a stable unique identifier: `FW-<FAMILY><n>` for requirements
(the family list is closed: XR, CAP, ISO, GW, TRA, FID, ENV, BP, CRED, DISC,
EGR — a new family is a Concepts-grade amendment), `FW-INV<n>` for invariants,
`FW-E2E-<nnn>` / `FW-ADV-<nnn>` for tests. The rules:
- **Minted once, in the defining document.** `formwork.md` once landed; an
  FEP's remainder document until then (`docs/fep-1.md` holds FW-FID5 and FW-E2E-040
  today). Exactly one definition per ID, and each definition site carries an
  HTML anchor named for the lowercase ID (`<a id="fw-cap2">`).
- **Never renumbered, never reused.** Sequences are monotonic and shared
  across documents; an FEP continues them and reserves blocks at adoption. A
  collision discovered at planning is resolved by renumbering the *unlanded*
  draft, never the landed spec (precedent: FEP-2, `docs/fep-2-plan.md` §0). A
  retired requirement's number stays retired.
- **Citations link in markdown, stay bare in code.** A markdown file cites an
  ID as a relative link to its defining anchor —
  `[FW-CAP2](formwork.md#fw-cap2)` — so a reviewer reaches the definition in
  one click. Rust, Python, and TOML cite the bare ID: it is the greppable
  currency, and it is what Comments means by the durable "why". (Rustdoc
  hyperlinking was evaluated and declined: most citations live in non-doc
  comments rustdoc never renders, and rustdoc cannot express repo-relative
  links. The convention is stated once, here and in `docs/STATUS.md` (the
  README is user-facing and carries no requirement IDs) — never as
  per-file boilerplate.)
- **Drift fails CI.** The harness canary (`py/harness/test_requirements.py`)
  fails when a cited ID has no definition, a definition lacks its anchor or is
  duplicated, or a requirement link points at the wrong file or a dead anchor
  — the same canary pattern as the catalog tests in
  `crates/formwork-cli/tests/profiles.rs`. Historical or draft numbering that
  deliberately does not resolve (a renumbering table) is quoted as inline
  code, which the canary and the linking rule both skip.
- Tests are named for the requirements they discharge, and the `formwork.md`
  §10 traceability table is the requirement→test map; a new requirement lands
  with its row.
- **Documents have audiences, and vocabulary flows inward only.** The layers,
  outermost first: `README.md` (users deciding/starting — plain claims, no
  requirement IDs), `examples/` (operators integrating — recipes and rule
  vocabulary), `formwork.md`/`constitution.md`/`docs/STATUS.md` (contributors —
  IDs, phases, doctrine), `docs/fep-*.md` and plans (design record — draft
  numbering, amendments). A document may cite vocabulary from its own layer or
  deeper, never from a layer outside it: a contributor convention stated only
  in a user document is a dangling pointer the moment that document is made
  honest for users (the precedent: this section once pointed at the README for
  the ID convention). *(Amended from the usability review's unstated-requirements
  pass.)*
Rationale: requirement IDs are the review currency of this repo — a reviewer
following FW-CRED6 from a diff to its definition should be one click, not a
manual search — and identifiers that can silently dangle, fork, or get
renumbered are worse than prose.

## Requirements authoring   [the statement is the unit; prose reads as spec]
A requirement is an object, not a paragraph: a stable ID (Requirements &
identifiers), one binding statement, and — as needed — a non-binding discussion
and its traceability. Connective prose that implies an obligation is a bug: if it
binds it gets an ID; otherwise it is marked background. The statement is testable
on its own; rationale, intent, candidate implementations, and open questions live
in the discussion beside it, never inside it. Requirements state *what* and *how
well*; design states *how* — an algorithm, schema, or technology is bound only
when the statement cites a decided standard or interface by reference (the MCP
wire format is such a foreign schema — Boundaries). The worked exemplar is
`formwork.md` §5: one requirement per row, an `FW-<FAMILY><n>` anchor plus a
single statement, rendered as a compact table, not a heavyweight template. Match
that shape, and never restate a rule already stated once — Vocabulary owns term
spellings, Requirements & identifiers owns IDs, Precedence & Conflicts owns the
deprecation rail — cite it instead. There is no priority scheme: a line binds or
it is background, and gating lives in the phases (`docs/STATUS.md`) and the
`formwork.md` §10 traceability table.

The binding statement has one shape: *the [actor] shall [verb] [object] [under
conditions] [to a stated level]*.
- Active voice, named actor; one obligation per ID — an obligation that could be
  met, waived, or verified on its own is split into a sibling ID.
- Every statement is verifiable by inspection, demonstration, analysis, or test,
  and the method is nameable. Words that defer the judgment — *appropriate,
  adequate, sufficient, fast, robust, seamless, user-friendly, as needed,
  minimize, maximize* — are quantified, defined in Vocabulary, or demoted to
  discussion. Escape hatches (*where possible, if feasible, whenever practical*)
  are replaced by a quantified condition, not kept.
- Every clock names its start event ("from readout completion," not "after
  processing"); conditions and exceptions live inside the statement; an
  unconditioned statement applies always.
- List semantics are explicit — "at least" (a floor) or "exactly" (exhaustive).
  "Shall be able to X" (a capability, demonstrated once) and "shall X for every
  input" (a continuous obligation) are different statements; choose deliberately.
- Limits, embargoes, and prohibitions are first-class requirements and carry the
  same quantified boundary as any other (the threat model, §Concepts, is written
  this way).
- A quantitative value is self-describing and defined once — named where Formwork
  already names config (the Blueprint schema, a parameter), not hardcoded twice in
  prose. An unknown value is TBD with an open question carrying an owner and a
  closure milestone (an FEP); values, parents, and references are cited, never
  invented. A statement with no genuine parent surfaces the gap — a missing parent
  tier, or a design choice that belongs a level down — rather than papering it with
  a fabricated one.

Prose style governs all connective text — scope, discussion, these rationale
lines. Declarative present tense; mechanism before rhetoric; a sentence that only
asserts significance is cut. No intensifiers or self-description (*real, actual,
deeply, critically, "it is important to note," "deliberate choice"*), no aphorism
or running metaphor, no personification (tools do not fight, decisions do not fail
dramatically). The "not X — Y" contrast earns its place only where X is a
plausible misreading, and rarely. Plain words over jargon-idiom: **error-prone**
not "footgun," **fallback** not "escape hatch," **scope of impact** not "blast
radius," **the common case** not "happy path." **Bold** marks defined terms,
parameter names, and table keys — nothing else. A document ends when its content
ends; there is no summary.

Per-requirement conformance — one obligation, named actor, verifiable method,
numbers self-described, clocks and exceptions in the statement, genuine parents,
terms exact — is review judgment. The mechanical part — a dangling ID, a missing
or duplicate anchor, a link to the wrong file — already fails CI through
`py/harness/test_requirements.py` and is not restated as prose.
Rationale: a requirement a reader can test without its author present is the whole
asset; prose that hides obligations in adjectives, or states one rule three ways,
is what makes a spec unfalsifiable and unmaintainable — the DRY-and-honesty
discipline the rest of this document applies to code, applied to the words.

## Boundaries   [parse, don't validate]
External data — the blueprint file, the host probe, MCP JSON-RPC from the agent and
backends, grant paths, CLI arguments — is parsed into internal types exactly
once, at the edge where it enters:
- the **blueprint** is parsed by serde into `Blueprint` at the CLI (`blueprint_load`), then the
  interior takes `Blueprint`, never re-reads the TOML;
- the **HostProfile** is the parsed host probe; the compiler trusts it and never
  re-probes the kernel;
- **grant/write/subtract paths** parse into `PathPattern` (absolute, no `..`)
  and canonicalize against the real filesystem at enforce time; a path that
  cannot be faithfully rendered into the backend's language **fails loud**,
  never a lossy rule that might silently not match (a missed `subtract` hole is
  a fail-open of the sensitive set — [FW-INV6](formwork.md#fw-inv6) forbids it);
- **MCP JSON-RPC** from the agent and stdio backends is foreign and less-trusted:
  parsed at the Gateway edge as newline-delimited frames bounded to a fixed
  maximum (fail the connection closed on overflow), and never leaked inward as
  `serde_json::Value` — interior code takes domain types.
Secrets never appear in the blueprint, compiled policy, report, or logs; the
sensitive set is denied by *path*, not by embedding anything secret.
Rationale: shape-checking scattered through the interior means
nobody knows what has been checked; one parse at the edge makes the
type system the durable record of what is known.

## Errors   [invariant fixed; doctrine is a slot]
Invariant: every failure is either handled at a named boundary or
terminates the program. No failure is silently absorbed.
Doctrine: **fail closed or fail loud, never fail-open-silent ([FW-INV6](formwork.md#fw-inv6)).**
This is the central rule of a sandboxing tool: a capability that cannot be
faithfully enforced is reported `Partial`/`Unenforceable` or errors — it is
never silently downgraded ([FW-XR1](formwork.md#fw-xr1)). Honesty is bidirectional: documents are a
claims surface, and *under*-claiming (an implemented capability described as a
stub) misleads its audience into a wrong decision exactly as over-claiming
does — where a prose claim is mechanically checkable against `detect`-able
facts or the test suite, prefer a canary that fails CI on drift (the
`test_requirements.py` pattern). *(Amended from the unstated-requirements
pass.)* Named boundaries where failure is handled:
the CLI shell (`formwork-cli`), the `enforce` install, and the Gateway
connection. In Rust terms:
- typed errors (`thiserror`) at the library/domain layers — `PathError`,
  `ConfineError`, `GatewayError`; opaque errors (`anyhow`) only in
  the `formwork-cli` shell. The boundary between them is the crate boundary.
  Typed-error variants are API surface — Growth applies.
- panics are program bugs, never control flow, and are especially forbidden on
  the capability-detection and enforce paths, where a panic would risk a silent
  open. This is doctrine, enforced by review today; the intended mechanism is
  clippy restriction lints (`clippy::unwrap_used` / `panic`), a Growth-gated
  addition not yet wired.
Rationale: mixed error strategies convert bugs into silent weirdness;
a single stated doctrine makes failure behavior predictable everywhere.

## Observability   [invariant fixed; doctrine is a slot]
Invariant: every invocation of this system can answer — what ran,
against what input, with what outcome — from its own telemetry.
Doctrine: structured `tracing` events, emitted at the same named boundaries
where errors are handled — one span per boundary crossing (compile, enforce,
each Gateway request), structured fields rather than formatted strings.
Libraries only *emit*; the subscriber is installed exactly once, at the CLI
entrypoint — no library crate installs a subscriber or configures logging.
Runtime grants and denials are emitted as structured records ([FW-FID3](formwork.md#fw-fid3)), and the
FidelityReport is the compile-time telemetry. No print debugging in committed
code — the only `println!` is the CLI writing its own result to stdout: the
stable JSON of the machine doors (`compile`, `detect`, `--json`) and the
human-readable result of the human doors (`explain`'s prose, `learn`'s
candidate listing — [FW-E2E-063](formwork.md#fw-e2e-063)). Both are product output, not logging; a
result that only reached stderr would vanish under quiet telemetry, which is
its own fail-silent.
Rationale: "fails loudly" needs somewhere to fail to, and a silently
downgraded confinement is as suspect as a crash; telemetry emitted at
the boundaries is what makes both audible.

## Layers   [named layers; dependency direction enforced in CI]
Dependencies point one way, from pure core toward the impure shell:

`formwork-blueprint` (pure domain: capability types, layer merge, catalog, launcher/env
decisions, discovery reverse-compile, narrowing)
→ `formwork-detect` (the only kernel-probing input)
→ `formwork-compile` (pure compiler: Blueprint + HostProfile → CompiledPolicy + report)
→ `formwork-confine` (kernel mechanisms)
→ `formwork-gateway` (the broker; the async layer)
→ `formwork-cli` (application shell; `anyhow`, entrypoint, subscriber)

`formwork-ssh` is a second application shell beside `formwork-cli` (FEP-7): it links no
Formwork crate and drives the `formwork` binary as a subprocess, so it adds nothing to that
binary's trust base and nothing may depend on it.

`formwork-compile` is pure and never calls the kernel ([FW-CAP5](formwork.md#fw-cap5)/[FW-E2E-026](formwork.md#fw-e2e-026));
`formwork-detect` and `formwork-confine` are the only layers that touch it. The
one async runtime is **tokio**, and it lives only in `formwork-gateway`; there
is no sync-in-async bridging outside named adapter modules. A change that needs
a wrong-direction import — or a kernel call in the compiler — means the design
is wrong, not the checker.
Rationale: one-way dependencies keep the system a hierarchy rather
than a web; if a change needs a wrong-direction import, the design
is wrong, not the checker.

## Growth   [default no; search before create; event-triggered pruning]
The default answer to any new capability axis, blueprint field, CLI flag or
subcommand, entry point, or dependency is no — first search for the existing
concept, function, or module that already expresses it, then show
that it can't. The Blueprint vocabulary is a *closed* enumeration ([FW-CAP1](formwork.md#fw-cap1)); adding a
capability axis is a Concepts amendment, not a casual field. Dependencies get
the hardest no: this is a sandboxing tool, so every crate added widens its trust
base — the CI uses only first-party actions for the same reason, and the Linux
backend's `landlock` and `seccompiler` crates were wired only once a real kernel
verified them. An abstraction
with one implementation and no second consumer is a Growth violation; typed-error
variants are API surface and count. Pruning is event-triggered: at each release /
version bump, not calendar-driven.
A release binary is self-contained: every documented feature works from the
shipped binary alone, and a feature that needs the repo checkout present is a
dev tool and is documented as one. `profiles/` is a source of build-time
embedded artifacts (`builtin:` — the [FW-CRED1](formwork.md#fw-cred1) catalog precedent), never a
runtime dependency. *(Amended from the unstated-requirements pass.)*
Rationale: surface area only ever grows unless refusal is the
default, reuse precedes creation, and deletion has a trigger. Reuse is also
the product thesis (§1): isolation the agent constantly trips over gets turned off.

## Comments   [why-only; prefer renaming over commenting]
No comments that describe what the code does. Only why, and only
when non-obvious. The repo convention is to cite the governing requirement
(e.g. `FW-INV6`, `FW-CAP2`) as the durable "why" — bare in code, linked in
markdown (Requirements & identifiers).
Rationale: comments that restate code rot and clutter; names carry
meaning durably, and a needed "what" comment signals a naming failure.

## Testing   [name the real boundary and harness; mock allowlist]
Tests exercise behavior at the system's real boundary:
- **Rust integration tests** spawn a confined child and probe allow *and* deny
  against the real kernel mechanism (Seatbelt on macOS, Landlock on Linux);
  report soundness ([FW-INV5](formwork.md#fw-inv5) / [FW-E2E-024](formwork.md#fw-e2e-024)) is paired allow/deny probes, never an
  assertion that the report agrees with itself.
- the **Python E2E harness** (`py/`, uv-managed) drives the `formwork` binary as
  a black-box subprocess CLI with generated traceability — the outermost real
  boundary.
- Linux enforcement runs in Docker/Lima with Docker's own seccomp/AppArmor
  disabled, so only Formwork's sandbox is under test.

Mock allowlist: **empty for behavior.** The kernel boundary is never mocked — a
mocked sandbox proves nothing, which is the whole point of [FW-INV5](formwork.md#fw-inv5). The one
defensible substitution is feeding the *pure* compiler a synthesized
`HostProfile` (e.g. compiling a Linux policy on a Mac, [FW-E2E-026](formwork.md#fw-e2e-026)): that
exercises a pure function on a chosen input, not a mock of enforcement. MCP
fixtures are real subprocess servers, not mocks. Tests are deterministic; a
flaky test is a bug in the test, and [FW-FID4](formwork.md#fw-fid4) (byte-identical compile) is the
strict form of that.

Tests exercise the boundary **in its least convenient realistic shape**, not a
comfortable one: for any observe/collect feature the primary case is the
fastest-failing workload (a process that dies on its first denial in a
millisecond — the canonical discovery shape), and a mechanism with a latency
window is tested *inside* that window ([FW-E2E-064](formwork.md#fw-e2e-064) is the precedent — a suite
that only ran workloads long enough for the feed to flush had proven nothing
about the runs users do). *(Amended from the unstated-requirements
pass.)*
Rationale: a fully mocked test verifies that the code does what the
code does; only behavior exercised at the real boundary catches
regressions — and for this project, "the report is honest" is
only true if a probe says so.

## Precedence & Conflicts
Precedence, highest first: (1) the universal sections above; (2) the merged Rust
rules within them; (3) anything else. A more specific rule wins only where its
section is a declared slot (the Errors doctrine and the Observability doctrine).

When any rule blocks the task at hand — for human or agent alike —
STOP. State the rule and the task in conflict, then propose either
a design change that fits or an amendment to this document.
Silently deviating and silently working around are the same act:
a parallel path invented to dodge the Confiner or the Gateway is a
deviation, not a solution.

Justified exceptions are recorded, never smuggled. Each records the
rule it suspends, the reason, and an expiry (a release or a date) — in the PR
that introduces it and, if long-lived, here. An expired, unresolved exception is
itself a conflict and triggers the STOP above. **Deprecated surface rides the
same rail**: a compat shim (a hidden alias, a kept flag) is an exception to the
command-surface rule it violates, so it records its removal event and is
pruned at that event like any exception — otherwise hidden surface accretes
invisibly, the exact failure Growth exists to stop. The live register is the
deprecations table in `docs/STATUS.md` (empty today: the hidden `detect` /
`enforce-self` / `accept` aliases and `--spec` were removed before the first
tagged release). *(Amended from the unstated-requirements pass.)*
Rationale: a constitution with no lawful exception teaches its
users to invent illegal ones; a tracked, expiring exception keeps
every deviation visible and temporary.
