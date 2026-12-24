# Contributing

Thanks for considering a contribution.

## Ground rules

- Be precise and technically direct; keep discussions focused on the change.
- All changes must keep the quality gates green:

```bash
npm run lint           # ESLint
npm run format:check   # Prettier
npm run typecheck      # tsc --noEmit
npm test -- --coverage # Vitest with thresholds (85/80/85/85)
npm run build          # tsup build + d.ts
```

## Workflow

1. **Discuss first for behavior changes.** Open an issue describing the use
   case before changing public API.
2. **Branch & commit.** Use Conventional Commit messages
   (`feat:`, `fix:`, `test:`, `docs:`, `bench:`, `chore:`, `ci:`).
3. **Tests required.** Bug fixes need a regression test that fails without the
   fix. New behavior needs unit coverage plus (where applicable) a
   property-based test.
4. **Docs required for public API changes.** Update `README.md` and
   `CHANGELOG.md` (Unreleased section).
5. **Security-relevant changes need adversarial cases.** Anything touching
   `EgressControl`, taint or audit hashing must add a bypass-attempt test
   (SSRF encodings, tampered records, non-listed taint sources).

## Design constraints

- **Zero runtime dependencies** in `dependencies` — new runtime deps will be
  rejected.
- The policy engine is pure: no I/O, no clock, no globals. Evaluation is a
  function of `(rules, call)`.
- No network I/O anywhere in `src/`. `EgressControl` decides about URLs; it
  never fetches them. Only `AuditJournal` touches the filesystem (append-only
  JSONL, opt-in).
- Gates fail closed: unknown/missing configuration (no approval gate for a
  `requireApproval` rule, no egress control for a network tool, missing call id
  under taint enforcement) denies the call rather than skipping the check.
- Audit records are append-only. Never mutate a record after `record()`; the
  hash chain must stay verifiable.

## Reporting bugs

Include: minimal reproduction (ideally a failing test), Node version, the rule
set and call shape, and expected vs actual behavior. Never include real API
keys, private credentials, or sensitive audit logs.
