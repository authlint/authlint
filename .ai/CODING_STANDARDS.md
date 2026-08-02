# Coding Standards

- Prefer explicit, boring Go.
- Keep packages cohesive and dependencies minimal.
- Return useful errors with context; do not hide validation failures.
- Keep security policy decisions visible in code and tests.
- Use stable rule IDs for findings.
- Test security behavior with table-driven tests and malformed inputs.
- Do not log JWT contents, claims, keys, or credentials by default.
- Document exported identifiers.
- Preserve deterministic JSON and terminal output where practical.
