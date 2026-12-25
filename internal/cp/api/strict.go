package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"

	gen "github.com/michaelwinser/airlock/api"
)

// strictBodies lists, per operation with a JSON body, the body's type. The
// generated server decodes bodies leniently; strictJSON rejects unknown
// fields first (ARCH-API-5, CODE-HTTP-3). Add every new operation that
// takes a body; TestStrictBodies checks the table against the spec.
var strictBodies = map[string]reflect.Type{
	"POST /v1/projects":                         reflect.TypeFor[gen.CreateProjectJSONRequestBody](),
	"POST /v1/edges":                            reflect.TypeFor[gen.CreateEdgeJSONRequestBody](),
	"POST /v1/sessions":                         reflect.TypeFor[gen.CreateSessionJSONRequestBody](),
	"PATCH /v1/settings":                        reflect.TypeFor[gen.UpdateSettingsJSONRequestBody](),
	"PUT /v1/policies/{name}":                   reflect.TypeFor[gen.ApplyPolicyJSONRequestBody](),
	"POST /v1/policies:dryRun":                  reflect.TypeFor[gen.DryRunPolicyJSONRequestBody](),
	"POST /v1/approvals":                        reflect.TypeFor[gen.RequestApprovalJSONRequestBody](),
	"POST /v1/approvals:decide":                 reflect.TypeFor[gen.DecideApprovalJSONRequestBody](),
	"POST /v1/waivers":                          reflect.TypeFor[gen.AddWaiverJSONRequestBody](),
	"POST /v1/waivers/{id}/revoke":              reflect.TypeFor[gen.RevokeWaiverJSONRequestBody](),
	"POST /v1/vex":                              reflect.TypeFor[gen.AddVEXJSONRequestBody](),
	"POST /v1/vex/{id}/revoke":                  reflect.TypeFor[gen.RevokeVEXJSONRequestBody](),
	"POST /v1/exports":                          reflect.TypeFor[gen.CreateExportJSONRequestBody](),
	"POST /v1/ledger/archive/{month}/rehydrate": reflect.TypeFor[gen.RehydrateMonthJSONRequestBody](),
}

// lenientBodies are operations whose bodies may carry fields this
// version does not know: the data plane's, since a newer edge may add
// optional fields (ARCH-API-4). TestStrictBodies checks that every
// operation with a body is in exactly one of the two tables.
var lenientBodies = map[string]bool{
	"POST /v1/dataplane/events": true,
	"POST /v1/findings:ingest":  true, // a report, in its own format
}

// strictJSON decodes the body of a listed operation into its type with
// unknown fields disallowed, then hands the same bytes on. It runs as a
// per-route middleware, after routing has set r.Pattern.
func strictJSON(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t, ok := strictBodies[r.Pattern] // "POST /v1/projects": the pattern names the method.
		if !ok {
			next.ServeHTTP(w, r)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			var tooBig *http.MaxBytesError
			if errors.As(err, &tooBig) {
				err = fmt.Errorf("the request body is larger than %d bytes", tooBig.Limit)
			}
			problems{}.send(w, kindBadRequest, err.Error())
			return
		}
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(reflect.New(t).Interface()); err != nil {
			problems{}.send(w, kindBadRequest, "invalid JSON body: "+err.Error())
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		next.ServeHTTP(w, r)
	})
}
