package fixtureregistry

import (
	"encoding/json"
	"fmt"
	"path"
	"strings"
	"time"
)

// buildGo serves modules over the GOPROXY protocol
// (https://go.dev/ref/mod#goproxy-protocol). Module paths must already be
// lowercase, so no case-encoding is needed. The modules are not in the
// public checksum database: clients set GONOSUMDB (or GOSUMDB=off) for them.
func buildGo(_ string, pkgs []Package, now time.Time, out docs) error {
	for _, p := range pkgs {
		if p.Name != strings.ToLower(p.Name) {
			return fmt.Errorf("go module path %q must be lowercase", p.Name)
		}
		prefix := "/go/" + p.Name + "/@v/"
		var list strings.Builder
		var latestInfo []byte
		for _, v := range p.sortedVersions() {
			info, err := json.Marshal(map[string]string{"Version": v.Version, "Time": rfc3339(now.Add(-v.Age))})
			if err != nil {
				return fmt.Errorf("info: %w", err)
			}
			gomod := fmt.Sprintf("module %s\n\ngo 1.21\n", p.Name)
			pkgName := path.Base(p.Name)
			root := p.Name + "@" + v.Version + "/"
			zip, err := zipBytes([]file{
				{root + "go.mod", gomod},
				{root + pkgName + ".go", fmt.Sprintf(
					"// Package %s is an Airlock fixture module.\npackage %s\n\n// Version is the module version.\nconst Version = %q\n",
					pkgName, pkgName, v.Version)},
			})
			if err != nil {
				return err
			}
			out.add(prefix+v.Version+".info", "application/json", info)
			out.add(prefix+v.Version+".mod", "text/plain; charset=utf-8", []byte(gomod))
			out.add(prefix+v.Version+".zip", "application/zip", zip)
			list.WriteString(v.Version + "\n")
			latestInfo = info
		}
		out.add(prefix+"list", "text/plain; charset=utf-8", []byte(list.String()))
		out.add("/go/"+p.Name+"/@latest", "application/json", latestInfo)
	}
	return nil
}
