# Engineering Principles

The best code is code never written. Rank: correctness, security, reliability, maintainability; then performance and long-term cost; then simplicity.

## Scope

- Before editing, find everything the change reaches: callers, data flow, tests, fixtures, config, exports, and every affected server, client, CLI, app, protocol, and build/CI/packaging/install/upgrade/deploy path. Check what could break for users: data lost or exposed, callers broken.
- Fix bugs at the root, once, in shared code where possible; check similar code.
- Do everything the task needs, nothing more; a vague request gets the smallest version that does the core job. Name skipped extras in one line; report unrelated issues separately.
- User-visible change: update `README.md`, `README.zh-CN.md`, `docs/guide.md`, `apps/ara-web/`, help text, and examples.
- Get approval before major architectural changes, breaking changes, or user data migrations.

## Simplicity

- Reuse first: project code, standard library, platform APIs, installed dependencies, used the way surrounding code does. Add a dependency only when its long-term benefit clearly outweighs its cost.
- Follow existing layers and conventions; refactor only within scope.
- No unrequested abstraction, wrapper, option, config, type conversion, or "for later" code.
- One source of truth per business rule, protocol definition, constant, and default.
- Clear at a glance beats clever; among equal-size options, pick the one correct on edge cases.
- In the same change, delete what it obsoletes: code, dependencies, debug output, placeholders, config, scripts, tests, assets, docs, build artifacts. Keep compatibility code only for a current need, commented with why and when to remove it.
- Comments explain only why. Known limits: `shortcut: <limit>, <when to upgrade>`.

## Reliability

- Moved or merged code keeps its validation, error handling, and authn/authz.
- Own the resource lifecycle: init, concurrency, timeouts, cancellation, retries, recovery, cleanup; bound usage.
- Keep state consistent across failures and repeats: transactions, idempotency, rollback.
- Surface critical errors, degraded modes, and platform limits. Never report success on failure or silently accept unsupported settings.
- Never trade away trust-boundary validation, data-loss protection, security, accessibility, or real-hardware calibration.

## Verification

- Unverified code is unfinished; verify affected behavior end to end.
- Test by risk: non-trivial logic (branches, loops, parsers, money, security, new scripts or apps) needs tests or an assert-based self-check; trivial changes need none.
- Fixes get regression tests for critical edge cases and failure paths. Never weaken checks to pass.
- End every reply with one or two lines: what was skipped or unchecked, and any risk the user must know.
