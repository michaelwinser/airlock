package fixtureregistry

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// buildGem serves the RubyGems compact index (/versions, /info/{name}), the
// versions API the engine reads publish times from, and .gem files.
func buildGem(base string, pkgs []Package, now time.Time, out docs) error {
	_ = base // gem URLs are relative to the source; no absolute links needed.
	sorted := append([]Package(nil), pkgs...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })

	var versionsFile strings.Builder
	versionsFile.WriteString("created_at: " + rfc3339(now) + "\n---\n")
	for _, p := range sorted {
		var info strings.Builder
		info.WriteString("---\n")
		var numbers []string
		var api []map[string]any
		for _, v := range p.sortedVersions() {
			gem, err := gemFile(p.Name, v.Version)
			if err != nil {
				return err
			}
			out.add(fmt.Sprintf("/gem/gems/%s-%s.gem", p.Name, v.Version), "application/octet-stream", gem)
			sum := sha256Hex(gem)
			fmt.Fprintf(&info, "%s |checksum:%s,ruby:>= 0,rubygems:>= 0\n", v.Version, sum)
			numbers = append(numbers, v.Version)
			api = append(api, map[string]any{
				"number": v.Version, "platform": "ruby", "created_at": rfc3339(now.Add(-v.Age)),
				"sha": sum, "prerelease": false, "licenses": []string{"MIT"},
			})
		}
		infoBody := []byte(info.String())
		out.add("/gem/info/"+p.Name, "text/plain; charset=utf-8", infoBody)
		fmt.Fprintf(&versionsFile, "%s %s %s\n", p.Name, strings.Join(numbers, ","), md5Hex(infoBody))
		// The API lists newest first, as rubygems.org does.
		for i, j := 0, len(api)-1; i < j; i, j = i+1, j-1 {
			api[i], api[j] = api[j], api[i]
		}
		apiBody, err := json.Marshal(api)
		if err != nil {
			return fmt.Errorf("versions api: %w", err)
		}
		out.add("/gem/api/v1/versions/"+p.Name+".json", "application/json", apiBody)
	}
	out.add("/gem/versions", "text/plain; charset=utf-8", []byte(versionsFile.String()))
	return nil
}

// gemFile builds a .gem: an uncompressed tar holding metadata.gz (the
// gemspec as YAML) and data.tar.gz (the files). The gemspec date is the
// fixed archive time, so the bytes do not depend on when the server started;
// publish times come from the versions API.
func gemFile(name, version string) ([]byte, error) {
	lib := "lib/" + strings.ReplaceAll(name, "-", "_") + ".rb"
	data, err := tarGz([]file{{lib, fmt.Sprintf("module AirlockFixture\n  VERSION = %q\nend\n", version)}})
	if err != nil {
		return nil, err
	}
	meta, err := gzipBytes([]byte(gemspecYAML(name, version, lib)))
	if err != nil {
		return nil, err
	}
	return tarBytes([]file{{"metadata.gz", string(meta)}, {"data.tar.gz", string(data)}})
}

func gemspecYAML(name, version, lib string) string {
	return fmt.Sprintf(`--- !ruby/object:Gem::Specification
name: %s
version: !ruby/object:Gem::Version
  version: %s
platform: ruby
authors:
- Airlock
autorequire:
bindir: bin
cert_chain: []
date: %s
dependencies: []
description: Airlock fixture gem
email:
executables: []
extensions: []
extra_rdoc_files: []
files:
- %s
homepage:
licenses:
- MIT
metadata: {}
post_install_message:
rdoc_options: []
require_paths:
- lib
required_ruby_version: !ruby/object:Gem::Requirement
  requirements:
  - - ">="
    - !ruby/object:Gem::Version
      version: '0'
required_rubygems_version: !ruby/object:Gem::Requirement
  requirements:
  - - ">="
    - !ruby/object:Gem::Version
      version: '0'
requirements: []
rubygems_version: 3.5.0
signing_key:
specification_version: 4
summary: Airlock fixture gem
test_files: []
`, name, version, archiveTime.Format("2006-01-02 15:04:05.000000000 Z"), lib)
}
