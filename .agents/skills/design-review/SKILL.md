---
name: design-review
description: Review a diff, or code you are about to change, against Ousterhout's red flags and turn each finding into a fix or a refactor proposal. Use before you open a pull request, when you review one, when a branch merges into an integration branch, and when a task would extend code that shows a red flag.
license: MIT
---

# Design review

Complexity is whatever makes code hard to understand or change (Ousterhout, _A Philosophy of Software Design_). It grows one reasonable change at a time, and agents copy the code beside their edit, so every diff either leaves that code worth copying or adds debt. This review finds the debt a diff adds or extends.

Run the repo's mechanical checks first (the structure, lint or type command its `AGENTS.md` names) and fix what they report. This review covers what no check can judge.

## Steps

1. **Get the scope.** Your own work: `git diff origin/<base>...HEAD`. A pull request: its diff. A merge into an integration branch: the incoming branch against the integration tip. List every added or renamed module, file, exported name, parameter, error and constant.
2. **Check the design note.** The PR body, plan or implementer report states _Home_, _Reuse_, _Interface_ and _Debt_ ([`references/agents-section.md`](references/agents-section.md) defines them). Check each claim against the diff: the change sits in the module named, the reuse search was real, the interface grew only as stated. A missing note is the first finding.
3. **Answer every red flag for every item from step 1.** Answer duplication questions with a search for the literal, idiom or name the new code uses, never from memory. Done means every item has every question answered, and every yes has its fix applied (your diff) or a review comment that quotes the question and the fix (someone else's).
4. **Sort findings into fixes and debt.** A red flag the diff introduces is fixed in the diff. A red flag already on the base that the diff only touches is debt: write a refactor proposal. Fix debt inside the diff only when the task would otherwise extend it and the developer agreed.

## Red flags

Each is a question; a yes calls for the fix that follows it.

1. **Information leakage.** Does one fact (a constant, limit, format, file layout, protocol field, call order or rule) live in two places, counting UI copy, tests, scripts and other packages? Fix: give it one home in the module that owns the concept, and import it everywhere else.
2. **Temporal decomposition.** Is code split by when it runs (fetch, then parse, then save; inbound and outbound) rather than by the knowledge it hides? Fix: merge the pieces that share knowledge into the module that owns it.
3. **Pass-through.** Does a new function, class, layer, parameter or variable only forward what it receives? Apply the deletion test: delete it in your head; when no complexity reappears in its callers, it was a pass-through. Fix: call the inner one, or hand the value to where it is used, and delete the wrapper.
4. **Complexity pushed up.** Must a caller now pass configuration, call in a set order, retry, translate an error, or check a status the module could handle itself? Fix: move that work into the module, so the common call needs none of it.
5. **Errors that need not exist.** Would a different definition remove a new error or special case (an empty list instead of not-found, an idempotent delete, a clamped value)? Fix: redefine the operation. Keep the errors a caller must react to, in the repo's one error shape.
6. **Special-general mixture.** Does a general module now carry one caller's special case, a demo or dry-run switch, a test hook, or one deployment's constant? Fix: move it to that caller, into the tests, or into configuration the composition root owns.
7. **Overexposure.** Is an interface wider than its callers need: an export only tests use, a long parameter list, a flag that selects behaviour, a return type that exposes internals? Fix: narrow it, and test through the interface.
8. **Conjoined code.** Can one piece be understood only by reading another: two functions walking the same structure, a pair that must be called together, a value set here and silently relied on there? Fix: merge them, or make the dependency part of the interface.
9. **Repetition.** Does the body, helper or shape already exist, maybe under another name or with drift? Fix: import the existing one. When it sits in another module's internals, move it to its home first.
10. **Unstated contract.** Does an interface carry a rule its types cannot express (units, invariants, required call order, error modes) with nothing stating it? Fix: encode it in a type or check when one is cheap; otherwise state it in one comment at the declaration.
11. **Vague name.** Did something need a word like `data`, `info`, `manager`, `utils`, `helper` or `handle`, or a comment to explain a surprise? Fix: name it after the decision it hides. When no single decision fits, it holds two: split it.
12. **Size.** Did a file pass the repo's limit, or about 400 lines where the repo sets none? Fix: split it by the decisions it hides, each part named after its own; a long file that hides one decision stays whole.

## Refactor proposal

Write debt, and any fix too big for the task, in this form: in the PR body, the review comment or the reply, and in the repo's debt record when its `AGENTS.md` names one.

- **Red flag**: its name from the list, with file:line for every site.
- **Cost today**: what a change in this area must touch now, and what a reader must keep in mind.
- **Target**: the modules after the refactor, the decision each hides in one sentence, and their interfaces.
- **Steps**: an order in which every step keeps the tests passing, prefactoring before features.
- **Size**: files touched, and whether it blocks the current task.

When the debt is already recorded, add the new evidence and raise its sighting count instead of opening another entry; an entry seen three times goes to the developer as the next refactor to schedule.

## Adopting this in a repo

[`references/agents-section.md`](references/agents-section.md) is the section to paste into a repo's `AGENTS.md`: the design note, the debt rule and the pointers back here. Fill its two placeholders, then add the repo's own checks and code map beside it.
