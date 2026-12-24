package fixtureregistry

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// buildCargo serves a sparse index (https://doc.rust-lang.org/cargo/reference/registry-index.html),
// crates.io's crate API, and crate downloads at {dl}/{name}/{name}-{version}.crate, the layout of
// static.crates.io that the engine expects.
func buildCargo(base string, pkgs []Package, now time.Time, out docs) error {
	config, err := json.Marshal(map[string]string{"dl": base + "/cargo/dl/{crate}/{crate}-{version}.crate"})
	if err != nil {
		return fmt.Errorf("config.json: %w", err)
	}
	out.add("/cargo/index/config.json", "application/json", config)

	for _, p := range pkgs {
		name := strings.ToLower(p.Name)
		var index strings.Builder
		api := cargoAPI{Crate: cargoCrate{ID: p.Name, Name: p.Name}}
		for _, v := range p.sortedVersions() {
			root := fmt.Sprintf("%s-%s/", p.Name, v.Version)
			crate, err := tarGz([]file{
				{root + "Cargo.toml", fmt.Sprintf(
					"[package]\nname = %q\nversion = %q\nedition = \"2021\"\nlicense = \"MIT\"\ndescription = \"Airlock fixture crate\"\n\n[lib]\npath = \"src/lib.rs\"\n",
					p.Name, v.Version)},
				{root + "src/lib.rs", fmt.Sprintf("/// The crate version.\npub const VERSION: &str = %q;\n", v.Version)},
			})
			if err != nil {
				return err
			}
			out.add(fmt.Sprintf("/cargo/dl/%s/%s-%s.crate", p.Name, p.Name, v.Version), "application/x-tar", crate)
			line, err := json.Marshal(map[string]any{
				"name": p.Name, "vers": v.Version, "deps": []any{}, "cksum": sha256Hex(crate),
				"features": map[string]any{}, "yanked": false, "pubtime": rfc3339(now.Add(-v.Age)),
			})
			if err != nil {
				return fmt.Errorf("index line: %w", err)
			}
			index.Write(line)
			index.WriteByte('\n')
			api.Versions = append(api.Versions, cargoVersion{Num: v.Version, Checksum: sha256Hex(crate), CreatedAt: rfc3339(now.Add(-v.Age)), License: "MIT"})
		}
		out.add("/cargo/index/"+cargoIndexPath(name), "text/plain; charset=utf-8", []byte(index.String()))
		body, err := json.Marshal(api)
		if err != nil {
			return fmt.Errorf("crate API: %w", err)
		}
		out.add("/cargo/api/v1/crates/"+p.Name, "application/json", body)
	}
	return nil
}

// cargoAPI is crates.io's GET /api/v1/crates/{name}, as much as release
// data reads (internal/cp/catalog/upstream).
type cargoAPI struct {
	Crate    cargoCrate     `json:"crate"`
	Versions []cargoVersion `json:"versions"`
}

type cargoCrate struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type cargoVersion struct {
	Num       string `json:"num"`
	Checksum  string `json:"checksum"`
	CreatedAt string `json:"created_at"`
	License   string `json:"license"`
}

// cargoIndexPath is the index file path for a lowercase crate name.
func cargoIndexPath(name string) string {
	switch len(name) {
	case 1:
		return "1/" + name
	case 2:
		return "2/" + name
	case 3:
		return "3/" + name[:1] + "/" + name
	default:
		return name[:2] + "/" + name[2:4] + "/" + name
	}
}
