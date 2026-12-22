// Package buildinfo reports the version a binary was built from.
//
// Version and Commit are set at link time by the Makefile:
//
//	-ldflags "-X github.com/michaelwinser/airlock/internal/shared/buildinfo.Version=v0.1.0
//	          -X github.com/michaelwinser/airlock/internal/shared/buildinfo.Commit=abc1234"
//
// When they are not set (go run, go test), the values recorded by the Go
// toolchain in the binary's build info are used instead.
package buildinfo

import (
	"fmt"
	"runtime"
	"runtime/debug"
)

// Version and Commit are overridden at link time. They are variables only
// so the linker can set them; nothing else may assign them.
var (
	Version = ""
	Commit  = ""
)

// Info describes a build.
type Info struct {
	Version   string
	Commit    string
	GoVersion string
}

// Get returns the build information for the running binary.
func Get() Info {
	return resolve(Version, Commit, debug.ReadBuildInfo)
}

// String formats the build information for a --version flag.
func (i Info) String() string {
	return fmt.Sprintf("%s (commit %s, %s)", i.Version, i.Commit, i.GoVersion)
}

func resolve(version, commit string, read func() (*debug.BuildInfo, bool)) Info {
	info := Info{Version: version, Commit: commit, GoVersion: runtime.Version()}
	if bi, ok := read(); ok {
		if info.Version == "" && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
			info.Version = bi.Main.Version
		}
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" && info.Commit == "" {
				info.Commit = s.Value
			}
		}
	}
	if info.Version == "" {
		info.Version = "dev"
	}
	if info.Commit == "" {
		info.Commit = "unknown"
	}
	return info
}
