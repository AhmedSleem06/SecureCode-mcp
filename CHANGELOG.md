# Changelog

## 0.13.1

- Deep mode runs its attack tests on monorepos: test bundles resolve imports from the importing file, so workspace packages that are linked only inside a sub-package (Bun, pnpm) load in the sandbox.
- Deep mode plans from misuse goals first (who can reach the file, what they would want, which connected files the path crosses). Its red-team round now runs at the agent's first finish proposal, measured against the budget the scan can still reach.
- Every finding the AI reviewer has not seen gets one review at the end of the scan, in standard and deep mode, including findings created by attack tests. Verdicts: confirmed, overrated (lower severity, original kept in `originalSeverity`), not reachable (severity low, reason in `openQuestions`) or unsure. Nothing is dropped.
- Deep results say how each "safe" was decided: by attack test, by reading the deciding code, or by reasoning (`safeTested`, `safeTraced`, `safeReasoning`).
- Search results list production code before test files and say how many test matches were left out.
- Two finish checks reject once and are then recorded as coverage gaps instead of blocking: a risk 4-5 cell closed only by reasoning, and an unread security-relevant range (still rejects while too little of the file has been read).
- Attack tests stop after 3 identical environment failures, recognised by their Node error code, and report "couldn't run in this environment" once.
- A server answer of "step in progress" is retried after a short wait instead of being reported to the agent as its own mistake.
- Scan memory only includes notes and gaps for the target file and its related files, capped at 6,000 characters.

## 0.13.0

- The agent scan is the only scanner. Removed: `securecode.scan`, `securecode.scan-batch`, `securecode.attack`, runtime probes, the server prove fallback, and the VS Code extension integration.
- Modes: `standard` (default) and `deep` (beta: threat checklist, red-team rounds and attack tests after one approval at the start of the scan).
- The finish checklist no longer rejects the agent's finish for missing evidence. Open questions are attached to the finding (`openQuestions`) and dropped once a proof answers them; who the attacker is and what they gain is judged by the AI reviewer. Source evidence follows the lines actually shown to the agent.
- Each finding reports whether the AI reviewer checked it (`aiReview`, plus `reviewCounts` on the result), including in cached results.
- Attack-test findings merge into an existing finding only when the analyst AI says it is the same issue; a merge never replaces the finding's own proof file.
- Framework-aware proofs: Express (full); Fastify, NestJS, Next.js, Koa, Hono, FastAPI, Flask, Django (beta); Docker sandboxes for Go, Ruby, PHP, Java (Maven, Gradle) and .NET.
- `securecode.memory` replaces the four memory tools; `decide-finding` gains decision `clear` (replaces `clear-finding-reviews`).
- `scan-dependencies`: full advisories (real severities, smallest safe upgrade), 13 lockfile formats. `scan-secrets`: rebuilt detector.
- CLI: `securecode-mcp scan --mode <standard|deep>`; `--depth` was removed.
