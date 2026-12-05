# AGENTS.md section

Paste the block below into a repo's `AGENTS.md` (or a global instruction file) and fill the two placeholders:

- `<HOME>`: where this repo says which module owns what, such as `docs/agents/code-map.md`. Without one: "the module whose decision the change touches".
- `<DEBT>`: where this repo records debt, such as "a GitHub issue labelled `design-debt`" or "`docs/design-debt.md`".

Translate it when the repo's agent docs use another language. Keep the leading words (_design note_, _Home_, _Reuse_, _Interface_, _Debt_, the red-flag names) as they are.

```markdown
## Design

Code here follows Ousterhout's _A Philosophy of Software Design_: complexity is
whatever makes code hard to understand or change, and it grows one reasonable
change at a time. Agents copy the code beside their edit, so leave that code
worth copying.

### Design note

Before the first edit of a change that adds a module, file, export, parameter
or error, or that touches more than one module, write a design note, and
repeat it in the PR body:

- **Home**: the module that owns the knowledge you are changing (<HOME>), and
  the decision it hides. Extend it before you create another.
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
  refactor proposal and record it in <DEBT>.

A refactor lands as its own commit or PR before the feature that needs it.
Run the `design-review` skill on your diff before you open a PR. For a new
interface, use `codebase-design` and design it twice; for a pattern the whole
project will follow, use `grill-architecture`.
```
