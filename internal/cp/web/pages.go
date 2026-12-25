package web

import (
	"net/http"
	"strings"

	gen "github.com/michaelwinser/airlock/api"
)

func (u *UI) pageRoutes() {
	u.mux.Handle("GET /ui/pending", u.signedIn(u.pending))
	u.mux.Handle("GET /ui/projects", u.signedIn(u.projects))
	u.mux.Handle("GET /ui/projects/{path...}", u.signedIn(u.project))
	u.mux.Handle("GET /ui/package", u.signedIn(u.pkg))
	u.mux.Handle("GET /ui/findings", u.signedIn(u.findings))
	u.mux.Handle("GET /ui/reports", u.signedIn(u.reports))
	u.mux.Handle("GET /ui/reports/{name}", u.signedIn(u.runReport))
}

// opt is s as an optional parameter: nil when empty.
func opt(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// versionless drops a package URL's version.
func versionless(purl string) string {
	slash := strings.Index(purl, "/")
	if at := strings.LastIndex(purl, "@"); at > slash && slash >= 0 {
		return purl[:at]
	}
	return purl
}

type listData[T any] struct {
	Items []T
	Next  string // the next page's cursor
	Query string // the page's own query, for the next link
}

func next(c *string) string {
	if c == nil {
		return ""
	}
	return *c
}

func (u *UI) pending(w http.ResponseWriter, r *http.Request) {
	state := gen.ListApprovalsParamsStateOpen
	resp, err := u.api.ListApprovalsWithResponse(r.Context(), &gen.ListApprovalsParams{State: &state, Cursor: opt(r.URL.Query().Get("cursor"))})
	if err == nil {
		err = check(resp.StatusCode(), resp.Body, http.StatusOK)
	}
	if err != nil {
		u.fail(w, r, err)
		return
	}
	u.pages.render(w, r, http.StatusOK, "pending", page{
		Title: "Pending approval", Nav: "pending",
		Data: listData[gen.ApprovalRequest]{Items: resp.JSON200.Items, Next: next(resp.JSON200.NextCursor)},
	})
}

func (u *UI) projects(w http.ResponseWriter, r *http.Request) {
	resp, err := u.api.ListProjectsWithResponse(r.Context(), &gen.ListProjectsParams{Cursor: opt(r.URL.Query().Get("cursor"))})
	if err == nil {
		err = check(resp.StatusCode(), resp.Body, http.StatusOK)
	}
	if err != nil {
		u.fail(w, r, err)
		return
	}
	u.pages.render(w, r, http.StatusOK, "projects", page{
		Title: "Projects", Nav: "projects",
		Data: listData[gen.Project]{Items: resp.JSON200.Items, Next: next(resp.JSON200.NextCursor)},
	})
}

type projectData struct {
	Project *gen.Project
	Usage   []gen.Usage
	More    bool // more usage than shown
	Builds  []gen.Build
}

func (u *UI) project(w http.ResponseWriter, r *http.Request) {
	ctx, path := r.Context(), r.PathValue("path")
	p, err := u.api.GetProjectWithResponse(ctx, path)
	if err == nil {
		err = check(p.StatusCode(), p.Body, http.StatusOK)
	}
	if err != nil {
		u.fail(w, r, err)
		return
	}
	usage, err := u.api.ListProjectUsageWithResponse(ctx, path, &gen.ListProjectUsageParams{})
	if err == nil {
		err = check(usage.StatusCode(), usage.Body, http.StatusOK)
	}
	if err != nil {
		u.fail(w, r, err)
		return
	}
	builds, err := u.api.ListProjectBuildsWithResponse(ctx, path, &gen.ListProjectBuildsParams{})
	if err == nil {
		err = check(builds.StatusCode(), builds.Body, http.StatusOK)
	}
	if err != nil {
		u.fail(w, r, err)
		return
	}
	u.pages.render(w, r, http.StatusOK, "project", page{Title: p.JSON200.Path, Nav: "projects", Data: projectData{
		Project: p.JSON200, Usage: usage.JSON200.Items, More: usage.JSON200.NextCursor != nil, Builds: builds.JSON200.Items,
	}})
}

type packageData struct {
	PURL     string
	Why      *gen.Why
	Users    []gen.Usage
	Findings []gen.Finding
}

func (u *UI) pkg(w http.ResponseWriter, r *http.Request) {
	ctx, purl := r.Context(), strings.TrimSpace(r.URL.Query().Get("purl"))
	d := packageData{PURL: purl}
	if purl == "" {
		u.pages.render(w, r, http.StatusOK, "package", page{Title: "Packages", Nav: "package", Data: d})
		return
	}
	users, err := u.api.ListPackageUsersWithResponse(ctx, purl, &gen.ListPackageUsersParams{})
	if err == nil {
		err = check(users.StatusCode(), users.Body, http.StatusOK)
	}
	if err != nil {
		u.fail(w, r, err)
		return
	}
	d.Users = users.JSON200.Items
	if strings.LastIndex(purl, "@") > strings.Index(purl, "/") {
		why, err := u.api.GetPackageWhyWithResponse(ctx, purl)
		if err == nil {
			err = check(why.StatusCode(), why.Body, http.StatusOK)
		}
		if err != nil {
			u.fail(w, r, err)
			return
		}
		d.Why = why.JSON200
	}
	all := gen.ListFindingsParamsStateAll
	f, err := u.api.ListFindingsWithResponse(ctx, &gen.ListFindingsParams{Package: opt(versionless(purl)), State: &all})
	if err == nil {
		err = check(f.StatusCode(), f.Body, http.StatusOK)
	}
	if err != nil && !isStatus(err, http.StatusBadRequest) { // Vulnerability analysis may be off.
		u.fail(w, r, err)
		return
	}
	if f != nil && f.JSON200 != nil {
		d.Findings = f.JSON200.Items
	}
	u.pages.render(w, r, http.StatusOK, "package", page{Title: purl, Nav: "package", Data: d})
}

type findingsData struct {
	listData[gen.Finding]
	State, Severity, Project string
}

func (u *UI) findings(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	d := findingsData{State: q.Get("state"), Severity: q.Get("severity"), Project: q.Get("project")}
	p := gen.ListFindingsParams{Project: opt(d.Project), Cursor: opt(q.Get("cursor"))}
	if d.State != "" {
		s := gen.ListFindingsParamsState(d.State)
		p.State = &s
	}
	if d.Severity != "" {
		s := gen.ListFindingsParamsSeverity(d.Severity)
		p.Severity = &s
	}
	resp, err := u.api.ListFindingsWithResponse(r.Context(), &p)
	if err == nil {
		err = check(resp.StatusCode(), resp.Body, http.StatusOK)
	}
	if err != nil {
		u.fail(w, r, err)
		return
	}
	q.Del("cursor")
	d.listData = listData[gen.Finding]{Items: resp.JSON200.Items, Next: next(resp.JSON200.NextCursor), Query: q.Encode()}
	u.pages.render(w, r, http.StatusOK, "findings", page{Title: "Findings", Nav: "findings", Data: d})
}

func (u *UI) reports(w http.ResponseWriter, r *http.Request) {
	resp, err := u.api.ListReportsWithResponse(r.Context())
	if err == nil {
		err = check(resp.StatusCode(), resp.Body, http.StatusOK)
	}
	if err != nil {
		u.fail(w, r, err)
		return
	}
	u.pages.render(w, r, http.StatusOK, "reports", page{Title: "Reports", Nav: "reports", Data: resp.JSON200.Items})
}

type reportData struct {
	Report                *gen.Report
	Info                  gen.ReportInfo
	Project, Since, Until string
}

// Takes reports whether the report takes param.
func (d reportData) Takes(param string) bool {
	for _, p := range d.Info.Params {
		if p == param {
			return true
		}
	}
	return false
}

func (u *UI) runReport(w http.ResponseWriter, r *http.Request) {
	ctx, q := r.Context(), r.URL.Query()
	list, err := u.api.ListReportsWithResponse(ctx)
	if err == nil {
		err = check(list.StatusCode(), list.Body, http.StatusOK)
	}
	if err != nil {
		u.fail(w, r, err)
		return
	}
	d := reportData{Project: q.Get("project"), Since: q.Get("since"), Until: q.Get("until")}
	found := false
	for _, i := range list.JSON200.Items {
		if i.Name == r.PathValue("name") {
			d.Info, found = i, true
		}
	}
	if !found {
		u.pages.status(w, r, http.StatusNotFound, "No such report", "The catalog has no report "+r.PathValue("name")+".")
		return
	}
	p := gen.GetReportParams{}
	if d.Takes("project") {
		p.Project = opt(d.Project)
	}
	if d.Takes("since") {
		p.Since = opt(d.Since)
	}
	if d.Takes("until") {
		p.Until = opt(d.Until)
	}
	rep, err := u.report(ctx, d.Info.Name, p)
	if err != nil && !isStatus(err, http.StatusBadRequest) {
		u.fail(w, r, err)
		return
	}
	d.Report = rep
	status := http.StatusOK
	var refused string
	if err != nil {
		status, refused = http.StatusBadRequest, err.Error()
	}
	u.pages.render(w, r, status, "report", page{Title: d.Info.Title, Nav: "reports", Error: refused, Data: d})
}

// isStatus reports whether err is the API refusing with status.
func isStatus(err error, status int) bool {
	ae, ok := err.(*apiError) //nolint:errorlint // check returns it unwrapped.
	return ok && ae.status == status
}
