# ADR-0011: Start with asserted identity in native credential fields

- **Status:** Accepted
- **Date:** 2026-12-21
- **Design reference:** DESIGN.md §5

## Context

Mandatory tokens slow onboarding (PRD D6). The engine rewrites artifact URLs to its `base_url`, so identity carried in a URL path prefix would be lost on downloads.

## Decision

Stage 1: clients name `<project>[~<build>]` in the basic-auth username or token field, with no verified secret. Stage 2 (M10) adds secrets in the same fields.

## Alternatives considered

- Tokens from day one.
- Identity in a URL path prefix.

## Consequences

- Attribution can be spoofed. Mitigated by network restriction and by org-wide policy (ADR-0012).
- Moving to verified identity changes only the secret.
