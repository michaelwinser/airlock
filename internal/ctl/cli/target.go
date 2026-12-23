package cli

import (
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/michaelwinser/airlock/internal/ctl/clientcfg"
	"github.com/michaelwinser/airlock/internal/shared/identity"
)

// targetFlags are the flags every client-configuration command shares.
// Each falls back to an environment variable (docs/configuration.md).
type targetFlags struct {
	url, project, build, caFile string
	anonymous                   bool
}

func (f *targetFlags) register(cmd *cobra.Command) {
	fl := cmd.Flags()
	fl.StringVar(&f.url, "url", "", "the Airlock edge's URL, such as https://airlock.example (default $AIRLOCK_URL)")
	fl.StringVar(&f.project, "project", "", "the project to name, such as payments-api (default $AIRLOCK_PROJECT)")
	fl.StringVar(&f.build, "build", "", "the build to name, such as build-0123 (default $AIRLOCK_BUILD)")
	fl.BoolVar(&f.anonymous, "anonymous", false, "configure the URLs only, naming no project (for an edge that admits anonymous requests)")
	fl.StringVar(&f.caFile, "ca-file", "", "a CA certificate file the clients should trust, such as the dev stack's (default $AIRLOCK_CA_FILE)")
}

// ciDefaults supplies project and build from a Forgejo or GitHub Actions
// run when neither flag nor AIRLOCK_* variable sets them.
type ciDefaults bool

func (f *targetFlags) resolve(env Env, ci ciDefaults) (clientcfg.Target, error) {
	pick := func(flag, name string) string {
		if flag != "" {
			return flag
		}
		return env.get(name)
	}
	raw := pick(f.url, "AIRLOCK_URL")
	if raw == "" {
		return clientcfg.Target{}, usagef("no Airlock URL: pass --url or set AIRLOCK_URL, for example https://airlock.example")
	}
	u, err := clientcfg.ParseURL(raw)
	if err != nil {
		return clientcfg.Target{}, usageError{err}
	}
	t := clientcfg.Target{URL: u}
	if t.CAFile, err = f.absolute(env, pick(f.caFile, "AIRLOCK_CA_FILE")); err != nil {
		return clientcfg.Target{}, err
	}
	if f.anonymous {
		if f.project != "" || f.build != "" {
			return clientcfg.Target{}, usagef("--anonymous names no project: drop --project and --build")
		}
		return t, nil
	}
	project, build := pick(f.project, "AIRLOCK_PROJECT"), pick(f.build, "AIRLOCK_BUILD")
	if ci {
		project, build = actionsDefaults(env, project, build)
	}
	if project == "" {
		return clientcfg.Target{}, usagef("no project: pass --project or set AIRLOCK_PROJECT (or --anonymous, if the edge admits anonymous requests)")
	}
	s := project
	if build != "" {
		s += identity.Separator + build
	}
	if t.Identity, err = identity.Parse(s); err != nil {
		return clientcfg.Target{}, usageError{err}
	}
	return t, nil
}

// actionsDefaults uses the repository as the project and the run as the
// build. Both Forgejo Actions and GitHub Actions set these variables.
func actionsDefaults(env Env, project, build string) (string, string) {
	if project == "" {
		project = strings.ToLower(env.get("GITHUB_REPOSITORY"))
	}
	if build == "" {
		if id := env.get("GITHUB_RUN_ID"); id != "" {
			build = "run-" + id
		}
	}
	return project, build
}

func (f *targetFlags) absolute(env Env, p string) (string, error) {
	if p == "" || filepath.IsAbs(p) {
		return p, nil
	}
	wd, err := env.Getwd()
	if err != nil {
		return "", err
	}
	return filepath.Join(wd, p), nil
}
