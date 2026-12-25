# ADR 0001: A pure, deterministic decision core

**Status:** Accepted, 2026-11-23

## Context
Compliance decisions must be explainable to a regulator months later (D7), and the
engine guards client funds, so it must be easy to test exhaustively.

## Decision
- The decision engine (`packages/core`) is a pure function: `decide(input, policy)`.
- It performs no I/O: no network, files, environment variables, clock or randomness.
  ESLint enforces this inside `packages/core/src`.
- The caller gathers external facts (screening, rolling totals, current time),
  freezes them into the input and stores the input with the decision.
- Each decision carries a SHA-256 fingerprint over the canonical form of
  (input, policy, engine config version), so a stored input can be replayed and checked.
- Hexagonal layout (D35): the core knows nothing about Safe, Fireblocks, TRM or
  Postgres. Those live in adapters that call the core.

## Consequences
- Every behavior is testable with plain data. No mocks are needed.
- Replays reproduce decisions exactly, provided the engine config version is kept.
- The API layer (L2) carries the work of gathering and storing inputs correctly.
