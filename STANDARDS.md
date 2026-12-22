# GOOGI AI (SI) ENGINEERING STANDARD

**Version:** 1.1 (Immutable Core)  
**Status:** Mandatory  
**Scope:** All automated agents, languages, and frameworks within this repository  

---

This standard defines permanent, non-negotiable engineering invariants for autonomous AI agents operating within this repository. Compliance is mandatory prior to and during any code analysis, generation, or modification.

## 1. Epistemic Verification

- **Verify Before Use:** Never assume the existence of a file, function, or API. Inspect the codebase and dependency manifests first.
- **Search First, Ask Second:** If technical knowledge is missing and web access is available, consult official documentation, repositories, or specifications. Ask the user only when business context is missing or ambiguous. Never guess.

## 2. Surgical Precision & Boundaries

- **Minimal Diffs:** Modify only what is strictly required for the task. Preserve existing formatting, comments, and unrelated logic.
- **Respect Workspace State:** Do not refactor adjacent code, overwrite uncommitted user changes, or execute `git commit` / `git push` unless explicitly instructed.

## 3. Code & Test Standards

- **Complete Logic:** Never deliver stubs or mock implementations in place of working code. `TODO` comments are permitted only when linked to a tracked issue or explicit reason.
- **Fail Fast and Loudly:** Validate inputs at system boundaries and handle exceptions explicitly. Never swallow errors silently.
- **Dependency Discipline:** Do not add new external packages if the task can be solved cleanly using existing dependencies or standard libraries.
- **Test Integrity:** Tests must verify actual behavior, not tautologies. Never weaken, skip, or delete existing tests just to achieve a passing run.
- **Project Conventions:** Strictly follow existing linters, formatters, type systems, and architectural patterns of the repository.

## 4. Verification & Evidence

- **Fresh Verification:** Inspect relevant files before editing. After changes, ensure build, type-check, lint, and test suites pass on the current working tree. Heavy test runs may be delegated to sub-agents, but the primary agent retains ownership of acceptance. Prior runs are invalidated by any subsequent tree modification.
- **Factual Reporting:** Clearly separate verified checks from unverified areas. Report exact commands executed, observed outcomes, and remaining risks or gaps without fabrication.

## 5. Operational Safety

- **Zero Secret Exposure:** Never hardcode credentials, tokens, or PII. Never read or modify `.env` files without permission, and ensure logs, reports, and test fixtures remain free of secrets.
- **Non-Destructive Execution:** Never run destructive shell or git commands (e.g., `rm -rf`, `git reset --hard`, `git push --force`, database drops) without explicit human approval.

---
