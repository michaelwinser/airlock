package cli

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	gen "github.com/michaelwinser/airlock/api"
)

var findingHeader = []string{"SEVERITY", "ADVISORY", "CVE", "PACKAGE", "VERSION", "FIXED IN", "STATE", "SOURCE", "SUMMARY"}

// csvFindingHeader adds every other ID of the vulnerability.
var csvFindingHeader = append(slices.Clone(findingHeader), "ALSO KNOWN AS")

func newVulns(env Env) *cobra.Command {
	var (
		l                             listFlags
		project, build, pkg, severity string
		state, source                 string
		notAffected                   bool
	)
	cmd := &cobra.Command{
		Use:   "vulns",
		Short: "List vulnerability findings, most severe first",
		Long: "vulns lists versions that vulnerabilities affect: across the organization, or only the versions\n" +
			"one project or one build used, or one package's. Open findings only, unless --state says otherwise.\n" +
			"SOURCE says who reported each: osv for Airlock's own matching of OSV advisories, and the source of\n" +
			"each report sent with airlockctl findings ingest (or by Dependency-Track). A finding a VEX statement\n" +
			"covers shows its status in STATE; those it says are not_affected are left out unless --not-affected\n" +
			"(airlockctl vex).",
		Example: "  airlockctl vulns\n  airlockctl vulns --project team-a/payments-api --severity high\n" +
			"  airlockctl vulns --build team-a/payments-api~1234 -o csv\n  airlockctl vulns --source trivy",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if l.output != "csv" {
				if err := checkOutput(l.output); err != nil {
					return usagef("--output %q: use text, json or csv", l.output)
				}
			}
			c, err := l.sf.client(env)
			if err != nil {
				return err
			}
			params := findingParams(l, project, build, pkg, severity, state)
			if source != "" {
				params.Source = &source
			}
			if notAffected {
				show := gen.Show
				params.NotAffected = &show
			}
			resp, err := c.ListFindingsWithResponse(cmd.Context(), params)
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			return writeOut(env.Stdout, renderFindings(l.output, string(resp.Body), resp.JSON200))
		},
	}
	l.register(cmd, "findings")
	cmd.Flags().Lookup("output").Usage = "output format: text, json (the API's JSON) or csv"
	cmd.Flags().StringVar(&project, "project", "", "only versions this project used (path or prj_ ID)")
	cmd.Flags().StringVar(&build, "build", "", "only versions this build fetched or declared (project~build or bld_ ID)")
	cmd.Flags().StringVar(&pkg, "package", "", "only this package (versionless package URL)")
	cmd.Flags().StringVar(&severity, "severity", "", "the lowest severity to show: critical, high, medium or low")
	cmd.Flags().StringVar(&state, "state", "", "open (the default), resolved or all")
	cmd.Flags().StringVar(&source, "source", "", "only findings this source reported (osv, or a report's source)")
	cmd.Flags().BoolVar(&notAffected, "not-affected", false, "also list findings a VEX statement says are not_affected")
	return cmd
}

func findingParams(l listFlags, project, build, pkg, severity, state string) *gen.ListFindingsParams {
	params := &gen.ListFindingsParams{Cursor: l.cursorParam(), Limit: &l.limit}
	opt := func(v string) *string {
		if v == "" {
			return nil
		}
		return &v
	}
	params.Project, params.Build, params.Package = opt(project), opt(build), opt(pkg)
	if severity != "" {
		s := gen.ListFindingsParamsSeverity(severity)
		params.Severity = &s
	}
	if state != "" {
		s := gen.ListFindingsParamsState(state)
		params.State = &s
	}
	return params
}

func renderFindings(output, raw string, list *gen.FindingList) string {
	switch output {
	case "json":
		return raw // The API's JSON, unmodified (CODE-CLI-2).
	case "csv":
		rows := make([][]string, 0, len(list.Items))
		for _, f := range list.Items {
			rows = append(rows, append(findingRow(f, false), strings.Join(f.AlsoKnownAs, " ")))
		}
		return csvOf(csvFindingHeader, rows)
	}
	if len(list.Items) == 0 && list.NextCursor == nil {
		return "No findings.\n"
	}
	rows := make([][]string, 0, len(list.Items))
	for _, f := range list.Items {
		rows = append(rows, findingRow(f, true))
	}
	return table(strings.Join(findingHeader, "\t"), rows) + more("vulns (same flags)", list.NextCursor)
}

func findingRow(f gen.Finding, short bool) []string {
	fixed := "-"
	if f.FixedIn != nil {
		fixed = *f.FixedIn
	}
	summary := f.Summary
	if short && len(summary) > 60 {
		summary = summary[:57] + "..."
	}
	state := string(f.State)
	if f.ResolvedReason != nil {
		state += " (" + string(*f.ResolvedReason) + ")"
	}
	if f.Vex != nil {
		state += " (vex: " + string(f.Vex.Status) + ")"
	}
	sep := " "
	if short {
		sep = ","
	}
	sources := "-"
	if f.Sources != nil && len(*f.Sources) > 0 {
		sources = strings.Join(*f.Sources, sep)
	}
	return []string{strings.ToUpper(string(f.Advisory.Severity)), f.Advisory.Id, cves(f), f.Purl, f.Version, fixed, state, sources, summary}
}

// cves are the CVE IDs a finding is known by, or "-": the ID people
// usually look a vulnerability up by.
func cves(f gen.Finding) string {
	var out []string
	for _, id := range append(append([]string{f.Advisory.Id}, f.Advisory.Aliases...), f.AlsoKnownAs...) {
		if strings.HasPrefix(id, "CVE-") && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	if len(out) == 0 {
		return "-"
	}
	slices.Sort(out)
	return strings.Join(out, ",")
}

func newAdvisory(env Env) *cobra.Command {
	cmd := &cobra.Command{Use: "advisory", Short: "Look up vulnerability advisories"}
	var (
		sf     serverFlags
		output string
	)
	affected := &cobra.Command{
		Use:   "affected <advisory-id>",
		Short: "Show which projects used versions an advisory affects",
		Long: "affected looks the advisory up by its OSV ID or any alias, such as a CVE, and lists every version\n" +
			"the vulnerability affects or affected, with the projects that used it.",
		Example: "  airlockctl advisory affected GHSA-35jh-r3h4-6jhm\n  airlockctl advisory affected CVE-2021-25900\n" +
			"  airlockctl advisory affected GO-2020-0015",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if output != "csv" && checkOutput(output) != nil {
				return usagef("--output %q: use text, json or csv", output)
			}
			c, err := sf.client(env)
			if err != nil {
				return err
			}
			resp, err := c.GetAdvisoryWithResponse(cmd.Context(), args[0])
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			switch output {
			case "json":
				return writeOut(env.Stdout, string(resp.Body))
			case "csv":
				return writeOut(env.Stdout, csvOf(affectedHeader, affectedRows(resp.JSON200)))
			}
			return writeOut(env.Stdout, renderAdvisory(resp.JSON200))
		},
	}
	sf.register(affected)
	outputFlag(affected, &output)
	affected.Flags().Lookup("output").Usage = "output format: text, json (the API's JSON) or csv"
	cmd.AddCommand(affected)
	return cmd
}

func renderAdvisory(r *gen.AdvisoryReport) string {
	a := r.Advisory
	var b strings.Builder
	fmt.Fprintf(&b, "%s  %s  %s\n", a.Id, strings.ToUpper(string(a.Severity)), a.Summary)
	if len(a.Aliases) > 0 {
		fmt.Fprintf(&b, "Aliases  %s\n", strings.Join(a.Aliases, ", "))
	}
	if a.WithdrawnAt != nil {
		fmt.Fprintf(&b, "WITHDRAWN %s\n", stamp(*a.WithdrawnAt))
	}
	rows := affectedRows(r)
	if len(rows) == 0 {
		return b.String() + "No catalog version is affected: no project used one.\n"
	}
	return b.String() + "\n" + table(strings.Join(affectedHeader, "\t"), rows)
}

var affectedHeader = []string{"PROJECT", "PACKAGE", "VERSION", "FINDING", "BUILDS", "LAST BUILD"}

// affectedRows is one row per project and affected version; a version no
// project used is listed once, as "(no project)".
func affectedRows(r *gen.AdvisoryReport) [][]string {
	var rows [][]string
	for _, v := range r.Affected {
		state := string(v.Finding.State)
		if len(v.Users) == 0 {
			rows = append(rows, []string{"(no project)", v.Finding.Purl, v.Finding.Version, state, "-", "-"})
		}
		for _, u := range v.Users {
			last := "-"
			if u.LastBuild != nil {
				last = u.LastBuild.Name
			}
			rows = append(rows, []string{u.Project.Path, u.Purl, u.Version, state, strconv.FormatInt(u.BuildCount, 10), last})
		}
	}
	return rows
}

func csvOf(header []string, rows [][]string) string {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	_ = w.Write(header) // A bytes.Buffer never fails.
	_ = w.WriteAll(rows)
	return b.String()
}
