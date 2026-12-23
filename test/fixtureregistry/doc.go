// Package fixtureregistry serves synthetic packages over the registry
// protocols of Airlock's day-one ecosystems, so tests never depend on public
// registries (ARCH-TEST-2).
//
// Every artifact is generated in memory at startup from a Catalog. Archives
// are built deterministically (fixed timestamps, sorted entries), so a
// package's digest depends only on its name and version, never on when the
// server started. Publish times are relative to the server's start time, so
// tests can place versions inside or outside a cooldown window.
//
// Routes, relative to the server's base URL:
//
//	npm       /npm/{name}                      packument
//	          /npm/{name}/-/{name}-{v}.tgz     tarball
//	PyPI      /pypi/simple/{name}/             simple index (HTML, or PEP 691 JSON)
//	          /pypi/pypi/{name}/json           JSON API (publish times)
//	          /pypi-files/packages/{h}/{h}/{hash}/{file}  wheels (files.pythonhosted.org layout)
//	Go        /go/{module}/@v/list | {v}.info | {v}.mod | {v}.zip, /go/{module}/@latest
//	Cargo     /cargo/index/config.json, /cargo/index/{prefix}/{name}
//	          /cargo/dl/{name}/{name}-{v}.crate
//	RubyGems  /gem/versions, /gem/info/{name}, /gem/api/v1/versions/{name}.json
//	          /gem/gems/{name}-{v}.gem
//
// Engine configuration pointing at this server: upstream.npm={base}/npm,
// upstream.pypi={base}/pypi, upstream.pypi_download={base}/pypi-files,
// upstream.go={base}/go, upstream.cargo={base}/cargo/index,
// upstream.cargo_download={base}/cargo/dl, upstream.gem={base}/gem.
//
// The server has no external dependencies and no failure modes beyond its
// listener; it is test infrastructure and is never deployed.
package fixtureregistry
