package cli

import (
	"bytes"
	"fmt"
	"net/http"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	gen "github.com/michaelwinser/airlock/api"
)

// listFlags are the flags every one-page list command takes.
type listFlags struct {
	sf     serverFlags
	output string
	cursor string
	limit  int
}

func (l *listFlags) register(cmd *cobra.Command, what string) {
	l.sf.register(cmd)
	outputFlag(cmd, &l.output)
	cmd.Flags().IntVar(&l.limit, "limit", 100, "the most "+what+" to show (1 to 500)")
	cmd.Flags().StringVar(&l.cursor, "cursor", "", "continue from a previous page's cursor")
}

func (l *listFlags) cursorParam() *string {
	if l.cursor == "" {
		return nil
	}
	return &l.cursor
}

// more is the line that tells how to get the next page.
func more(command string, next *string) string {
	if next == nil {
		return ""
	}
	return fmt.Sprintf("More: airlockctl %s --cursor %s\n", command, *next)
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func table(header string, rows [][]string) string {
	var b bytes.Buffer
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, header) // A bytes.Buffer never fails.
	for _, r := range rows {
		_, _ = fmt.Fprintln(tw, strings.Join(r, "\t"))
	}
	_ = tw.Flush()
	return b.String()
}

func newPackage(env Env) *cobra.Command {
	cmd := &cobra.Command{Use: "package", Short: "Ask the ledger about a package"}
	var l listFlags
	users := &cobra.Command{
		Use:   "users <purl>",
		Short: "List the projects that used a package, most recent first",
		Long: "users lists every project that fetched the package, one row per version, with its builds.\n" +
			"Give a version (pkg:npm/lodash@4.17.21) to ask about that version only.",
		Example: "  airlockctl package users pkg:npm/lodash\n  airlockctl package users pkg:pypi/requests@2.32.3",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkOutput(l.output); err != nil {
				return err
			}
			c, err := l.sf.client(env)
			if err != nil {
				return err
			}
			resp, err := c.ListPackageUsersWithResponse(cmd.Context(), args[0], &gen.ListPackageUsersParams{Cursor: l.cursorParam(), Limit: &l.limit})
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			if l.output == "json" {
				return writeOut(env.Stdout, string(resp.Body))
			}
			list := resp.JSON200
			if len(list.Items) == 0 && list.NextCursor == nil {
				return writeOut(env.Stdout, "No project has fetched "+args[0]+" through Airlock.\n")
			}
			var rows [][]string
			for _, u := range list.Items {
				rows = append(rows, []string{u.Project.Path, u.Version, fmt.Sprint(u.BuildCount), lastBuild(u.LastBuild), stamp(u.FirstSeen), stamp(u.LastSeen)})
			}
			return writeOut(env.Stdout, table("PROJECT\tVERSION\tBUILDS\tLAST BUILD\tFIRST SEEN\tLAST SEEN", rows)+
				more("package users "+args[0], list.NextCursor))
		},
	}
	l.register(users, "uses")
	cmd.AddCommand(users)
	return cmd
}

func lastBuild(b *gen.BuildRef) string {
	if b == nil {
		return "-"
	}
	return b.Name
}

func newUsage(env Env) *cobra.Command {
	var l listFlags
	cmd := &cobra.Command{
		Use:     "usage <project>",
		Short:   "List the package versions a project used, most recent first",
		Example: "  airlockctl usage team-a/payments-api",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkOutput(l.output); err != nil {
				return err
			}
			c, err := l.sf.client(env)
			if err != nil {
				return err
			}
			resp, err := c.ListProjectUsageWithResponse(cmd.Context(), args[0], &gen.ListProjectUsageParams{Cursor: l.cursorParam(), Limit: &l.limit})
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			if l.output == "json" {
				return writeOut(env.Stdout, string(resp.Body))
			}
			list := resp.JSON200
			if len(list.Items) == 0 && list.NextCursor == nil {
				return writeOut(env.Stdout, args[0]+" has fetched no packages through Airlock.\n")
			}
			var rows [][]string
			for _, u := range list.Items {
				rows = append(rows, []string{u.Purl, u.Version, fmt.Sprint(u.BuildCount), lastBuild(u.LastBuild), stamp(u.LastSeen)})
			}
			return writeOut(env.Stdout, table("PACKAGE\tVERSION\tBUILDS\tLAST BUILD\tLAST SEEN", rows)+more("usage "+args[0], list.NextCursor))
		},
	}
	l.register(cmd, "versions")
	return cmd
}

func newBuild(env Env) *cobra.Command {
	cmd := &cobra.Command{Use: "build", Short: "List builds and show what they fetched"}
	cmd.AddCommand(newBuildList(env), newBuildShow(env))
	return cmd
}

func newBuildList(env Env) *cobra.Command {
	var l listFlags
	cmd := &cobra.Command{
		Use:   "list <project>",
		Short: "List a project's builds, most recent first",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkOutput(l.output); err != nil {
				return err
			}
			c, err := l.sf.client(env)
			if err != nil {
				return err
			}
			resp, err := c.ListProjectBuildsWithResponse(cmd.Context(), args[0], &gen.ListProjectBuildsParams{Cursor: l.cursorParam(), Limit: &l.limit})
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			if l.output == "json" {
				return writeOut(env.Stdout, string(resp.Body))
			}
			list := resp.JSON200
			if len(list.Items) == 0 && list.NextCursor == nil {
				return writeOut(env.Stdout, "No builds of "+args[0]+" have fetched packages.\n")
			}
			var rows [][]string
			for _, b := range list.Items {
				rows = append(rows, []string{b.Name, b.Id, fmt.Sprint(b.Versions), optStamp(b.FirstAt), optStamp(b.LastAt)})
			}
			return writeOut(env.Stdout, table("BUILD\tID\tVERSIONS\tFIRST FETCH\tLAST FETCH", rows)+more("build list "+args[0], list.NextCursor))
		},
	}
	l.register(cmd, "builds")
	return cmd
}

func optStamp(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return stamp(*t)
}

func newBuildShow(env Env) *cobra.Command {
	var (
		sf     serverFlags
		output string
	)
	cmd := &cobra.Command{
		Use:     "show <project~build|build-id>",
		Short:   "Show the package versions a build fetched",
		Example: "  airlockctl build show team-a/payments-api~build-0123",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkOutput(output); err != nil {
				return err
			}
			c, err := sf.client(env)
			if err != nil {
				return err
			}
			resp, err := c.GetBuildWithResponse(cmd.Context(), args[0])
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			if output == "json" {
				return writeOut(env.Stdout, string(resp.Body))
			}
			return writeOut(env.Stdout, buildText(resp.JSON200))
		},
	}
	sf.register(cmd)
	outputFlag(cmd, &output)
	return cmd
}

func buildText(b *gen.BuildDetail) string {
	fetched := "nothing"
	if b.FirstAt != nil && b.LastAt != nil {
		noun := "versions"
		if b.Versions == 1 {
			noun = "version"
		}
		fetched = fmt.Sprintf("%d %s, %s to %s", b.Versions, noun, stamp(*b.FirstAt), stamp(*b.LastAt))
	}
	var head strings.Builder
	fmt.Fprintf(&head, "Build    %s\nID       %s\nProject  %s (%s)\nFetched  %s\n", b.Identity, b.Id, b.Project.Path, b.Project.Id, fetched)
	head.WriteString(metadataText(b.Metadata))
	files := deref(b.DeclaredFiles)
	head.WriteString(declaredText(files))
	only := deref(b.DeclaredOnly)
	if len(b.Components) == 0 && len(only) == 0 {
		return head.String()
	}
	reconciled := len(files) > 0
	header := "PACKAGE\tVERSION"
	if reconciled {
		header += "\tRECONCILED"
	}
	rows := make([][]string, 0, len(b.Components)+len(only))
	for _, comp := range b.Components {
		row := []string{comp.Purl, comp.Version}
		if reconciled {
			state := "fetched, declared"
			if comp.Declared != nil && !*comp.Declared {
				state = "fetched, not declared"
			}
			row = append(row, state)
		}
		rows = append(rows, row)
	}
	for _, comp := range only {
		rows = append(rows, []string{comp.Purl, comp.Version, "declared, not fetched through Airlock"})
	}
	out := head.String() + "\n" + table(header, rows)
	if reconciled {
		out += reconcileNote(b.Components, only)
	}
	return out
}

func declaredText(files []gen.DeclaredFile) string {
	var b strings.Builder
	for i, f := range files {
		label := "Declared"
		if i > 0 {
			label = ""
		}
		incomplete := ""
		if f.PartsReceived < f.Parts {
			incomplete = fmt.Sprintf(", %d of %d parts received so far", f.PartsReceived, f.Parts)
		}
		fmt.Fprintf(&b, "%-8s %s (%s, sha256 %.12s…, %s%s)\n", label, f.File, f.Ecosystem, f.Sha256, stamp(f.DeclaredAt), incomplete)
	}
	return b.String()
}

func metadataText(m *gen.BuildMetadata) string {
	if m == nil {
		return ""
	}
	var b strings.Builder
	for _, f := range []struct{ label, v string }{
		{"Commit", deref(m.Commit)}, {"Branch", deref(m.Branch)}, {"Pipeline", deref(m.PipelineUrl)},
	} {
		if f.v != "" {
			fmt.Fprintf(&b, "%-8s %s\n", f.label, f.v)
		}
	}
	switch {
	case m.StartedAt != nil && m.FinishedAt != nil:
		fmt.Fprintf(&b, "Ran      %s to %s\n", stamp(*m.StartedAt), stamp(*m.FinishedAt))
	case m.StartedAt != nil:
		fmt.Fprintf(&b, "Started  %s\n", stamp(*m.StartedAt))
	case m.FinishedAt != nil:
		fmt.Fprintf(&b, "Finished %s\n", stamp(*m.FinishedAt))
	}
	return b.String()
}

// reconcileNote explains the mismatches, if any (FR-3.5).
func reconcileNote(fetched, only []gen.Component) string {
	notDeclared := 0
	for _, c := range fetched {
		if c.Declared != nil && !*c.Declared {
			notDeclared++
		}
	}
	var b strings.Builder
	if len(only) > 0 {
		fmt.Fprintf(&b, "\n%d declared but not fetched through Airlock: served from a client cache, or fetched around Airlock. (A go.sum also lists modules a build never downloads.)\n", len(only))
	}
	if notDeclared > 0 {
		fmt.Fprintf(&b, "\n%d fetched but not declared: tooling the build fetched, or an incomplete lockfile.\n", notDeclared)
	}
	return b.String()
}

// deref is *p, or the zero value for nil.
func deref[T any](p *T) T {
	var zero T
	if p == nil {
		return zero
	}
	return *p
}
