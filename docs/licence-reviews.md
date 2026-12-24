# Licence reviews

`make licenses` (CODE-DEP-3) classifies every dependency's licence with
go-licenses. A module whose licence file it cannot classify is reviewed by
hand, listed here, and named in `LICENSE_REVIEWED` in the Makefile, which
the check then skips. Review again when the module's version changes in
`go.mod`.

| Module | Version reviewed | Licence | Why go-licenses fails | Needed by | Reviewed |
|---|---|---|---|---|---|
| `github.com/oapi-codegen/nullable` | v1.2.0 | Apache-2.0 (the licence's short notice, "Licensed under the Apache License, Version 2.0", in `LICENSE`) | The file is the 13-line notice, not the full licence text | `git-pkgs/enrichment`'s ecosyste.ms client (`internal/cp/catalog/upstream`, `upstream.source: ecosystems`) | 2026-12-24 |
