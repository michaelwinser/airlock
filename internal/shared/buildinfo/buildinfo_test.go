package buildinfo

import (
	"runtime/debug"
	"testing"
)

func TestResolve(t *testing.T) {
	t.Parallel()
	withBuildInfo := func(version, revision string) func() (*debug.BuildInfo, bool) {
		return func() (*debug.BuildInfo, bool) {
			bi := &debug.BuildInfo{Main: debug.Module{Version: version}}
			if revision != "" {
				bi.Settings = []debug.BuildSetting{{Key: "vcs.revision", Value: revision}}
			}
			return bi, true
		}
	}
	noBuildInfo := func() (*debug.BuildInfo, bool) { return nil, false }

	tests := []struct {
		name        string
		version     string
		commit      string
		read        func() (*debug.BuildInfo, bool)
		wantVersion string
		wantCommit  string
	}{
		{"linker values win", "v1.2.3", "abc", withBuildInfo("v9.9.9", "zzz"), "v1.2.3", "abc"},
		{"falls back to module build info", "", "", withBuildInfo("v0.4.0", "def"), "v0.4.0", "def"},
		{"devel module version is ignored", "", "", withBuildInfo("(devel)", ""), "dev", "unknown"},
		{"no build info", "", "", noBuildInfo, "dev", "unknown"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := resolve(tc.version, tc.commit, tc.read)
			if got.Version != tc.wantVersion || got.Commit != tc.wantCommit {
				t.Errorf("resolve() = %q/%q, want %q/%q", got.Version, got.Commit, tc.wantVersion, tc.wantCommit)
			}
			if got.GoVersion == "" {
				t.Error("GoVersion is empty")
			}
		})
	}
}
