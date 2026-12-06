## Agent skills

### Issue tracker

Issues, specs and wayfinder maps live in this repo's GitHub Issues, through the `gh` CLI. See `docs/agents/issue-tracker.md`.

### Triage labels

The five default triage labels, each named after its role (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: one `GLOSSARY.md` and `docs/adr/` at the repo root, created when the first term or decision is settled. See `docs/agents/domain.md`.

## Design

Code here follows Ousterhout's _A Philosophy of Software Design_: complexity is
whatever makes code hard to understand or change, and it grows one reasonable
change at a time. Agents copy the code beside their edit, so leave that code
worth copying.

### Design note

Before the first edit of a change that adds a module, file, export, parameter
or error, or that touches more than one module, write a design note, and
repeat it in the PR body:

- **Home**: the module that owns the knowledge you are changing (the module
  whose decision the change touches, see `GLOSSARY.md`), and the decision it
  hides. Extend it before you create another.
- **Reuse**: what already does part of the job, by file and symbol, or what
  you searched for.
- **Interface**: what callers must learn after the change. Prefer the version
  that keeps it the same or smaller.
- **Debt**: red flags in the code you touch (information leakage, temporal
  decomposition, pass-through, complexity pushed up, errors that need not
  exist, special-general mixture, overexposure, conjoined code, repetition),
  or "none seen".

### Debt

Much of this code was written by agents making locally reasonable changes.
When the code you touch shows a red flag:

- If your task would copy or extend it, stop before implementing and write a
  refactor proposal in the form the `design-review` skill gives. The developer
  chooses between the refactor and a tactical patch.
- Otherwise finish without copying the pattern, then end your reply with the
  refactor proposal and record it in a GitHub issue on
  `cogniarg/safe-email-html` labelled `design-debt`.

A refactor lands as its own commit or PR before the feature that needs it.
Run the `design-review` skill on your diff before you open a PR. For a new
interface, use `codebase-design` and design it twice; for a pattern the whole
project will follow, use `grill-architecture`.

### Structure checks

`pnpm run check:structure` runs knip (unused files, exports and dependencies)
and a 500-line limit on every source file, tests included. CI runs it as its
own job.

Fix what the checks report. When a line truly needs an exception, suppress it
inline at that line with its reason; config only selects rules and names
generated, vendored and build files.
