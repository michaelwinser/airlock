package fixtureregistry

import (
	"encoding/json"
	"fmt"
	"time"
)

// buildNPM serves packuments and tarballs in the layout of
// registry.npmjs.org. Scoped packages are not supported.
func buildNPM(base string, pkgs []Package, now time.Time, out docs) error {
	for _, p := range pkgs {
		versions := map[string]any{}
		times := map[string]string{}
		var latest string
		var oldest, newest time.Time
		for _, v := range p.sortedVersions() {
			pkgJSON, err := json.MarshalIndent(map[string]any{
				"name": p.Name, "version": v.Version, "main": "index.js", "license": "MIT",
				"description": "Airlock fixture package",
			}, "", "  ")
			if err != nil {
				return fmt.Errorf("package.json: %w", err)
			}
			tgz, err := tarGz([]file{
				{"package/package.json", string(pkgJSON) + "\n"},
				{"package/index.js", fmt.Sprintf("module.exports = %q;\n", p.Name+"@"+v.Version)},
			})
			if err != nil {
				return err
			}
			filename := fmt.Sprintf("%s-%s.tgz", p.Name, v.Version)
			tarball := fmt.Sprintf("/npm/%s/-/%s", p.Name, filename)
			out.add(tarball, "application/octet-stream", tgz)

			versions[v.Version] = map[string]any{
				"name": p.Name, "version": v.Version, "main": "index.js", "license": "MIT",
				"dist": map[string]any{
					"tarball":   base + tarball,
					"shasum":    sha1Hex(tgz),
					"integrity": sha512Integrity(tgz),
				},
			}
			published := now.Add(-v.Age)
			times[v.Version] = rfc3339(published)
			if oldest.IsZero() || published.Before(oldest) {
				oldest = published
			}
			if published.After(newest) {
				newest = published
			}
			latest = v.Version
		}
		times["created"] = rfc3339(oldest)
		times["modified"] = rfc3339(newest)
		packument, err := json.Marshal(map[string]any{
			"name":      p.Name,
			"dist-tags": map[string]string{"latest": latest},
			"versions":  versions,
			"time":      times,
		})
		if err != nil {
			return fmt.Errorf("packument: %w", err)
		}
		out.add("/npm/"+p.Name, "application/json", packument)
	}
	return nil
}
