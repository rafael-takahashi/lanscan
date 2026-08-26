## Context
- LAN scanning, logging and notification project.
- Go, Bubbletea.

## Rules
- Follow Single Responsibility Principle and keep functions in the range of 4-20 lines and files less than 500 lines.
- Avoid deep nesting. Use early returns.
- Functions, interfaces and variable names MUST be greppable (avoid generic names like `data` or `handler`).
- TDD is required. Every function should have corresponding tests, especially edge cases. Test mocks should be centralized in mock intefaces/structs, not inline stubs.
- Keep/Add only comments that provide implementation decisions and reasoning as useful context.
- Follow conventional commits
