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

// asFlag registers --as: the name an approver or requester gives, for
// the audit log. Until M9 it is asserted, not verified.
func asFlag(cmd *cobra.Command, as *string) {
	cmd.Flags().StringVar(as, "as", "", "your name, for the audit log (default $AIRLOCK_AS, then $USER)")
}

func (e Env) as(flag string) (string, error) {
	for _, v := range []string{flag, e.get("AIRLOCK_AS"), e.get("USER")} {
		if v = strings.TrimSpace(v); v != "" {
			return v, nil
		}
	}
	return "", usagef("give your name with --as, or set AIRLOCK_AS")
}

func newPending(env Env) *cobra.Command {
	var (
		sf     serverFlags
		output string
		state  string
	)
	cmd := &cobra.Command{
		Use:   "pending",
		Short: "List versions waiting for approval",
		Long: "pending lists open approval requests, oldest first: versions an approval rule keeps out until\n" +
			"someone approves them, and versions someone asked for. Approve or deny one with\n" +
			"airlockctl approve|deny <purl@version>.",
		Example: "  airlockctl pending\n  airlockctl pending --state approved",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := checkOutput(output); err != nil {
				return err
			}
			c, err := sf.client(env)
			if err != nil {
				return err
			}
			st := gen.ListApprovalsParamsState(state)
			limit := 500
			resp, err := c.ListApprovalsWithResponse(cmd.Context(), &gen.ListApprovalsParams{State: &st, Limit: &limit})
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			if output == "json" {
				return writeOut(env.Stdout, string(resp.Body))
			}
			return writeOut(env.Stdout, approvalsText(resp.JSON200.Items, state))
		},
	}
	cmd.Flags().StringVar(&state, "state", "open", "open, approved or denied")
	sf.register(cmd)
	outputFlag(cmd, &output)
	return cmd
}

func approvalsText(rs []gen.ApprovalRequest, state string) string {
	if len(rs) == 0 {
		return "no " + state + " approval requests\n"
	}
	var b bytes.Buffer
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "VERSION\tWANTED BY\tAPPROVERS\tOPENED\tREQUEST")
	for _, r := range rs {
		by := strings.Join(r.Rules, ", ")
		if r.RequestedBy != nil {
			by = strings.TrimPrefix(by+", ", ", ") + *r.RequestedBy
			if r.Reason != nil {
				by += " (" + *r.Reason + ")"
			}
		}
		groups := strings.Join(r.Groups, ", ")
		if groups == "" {
			groups = "-"
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", r.Purl, by, groups, r.OpenedAt.UTC().Format(time.RFC3339), r.Id)
	}
	_ = tw.Flush()
	return b.String()
}

func newDecide(env Env, approve bool) *cobra.Command {
	var (
		sf     serverFlags
		output string
		as     string
		reason string
	)
	verb, word := "deny", "Deny"
	long := "deny refuses a version waiting for approval: its approval rules deny it. A reason is required."
	if approve {
		verb, word = "approve", "Approve"
		long = "approve lets a version waiting for approval through, and lifts its cooldown. Edges apply it\n" +
			"from their next snapshot, within a minute."
	}
	cmd := &cobra.Command{
		Use:     verb + " <purl@version>",
		Short:   word + " a version waiting for approval",
		Long:    long + "\nThe audit log records your name (--as); until M9 any admin-token holder can approve.",
		Example: "  airlockctl " + verb + " pkg:npm/left-pad@1.3.0 --as alice --reason \"reviewed the diff\"",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return decide(cmd, env, &sf, args[0], approve, as, reason, output)
		},
	}
	asFlag(cmd, &as)
	cmd.Flags().StringVar(&reason, "reason", "", "why (required to deny)")
	sf.register(cmd)
	outputFlag(cmd, &output)
	return cmd
}

// decide runs approve or deny.
func decide(cmd *cobra.Command, env Env, sf *serverFlags, purl string, approve bool, as, reason, output string) error {
	if err := checkOutput(output); err != nil {
		return err
	}
	name, err := env.as(as)
	if err != nil {
		return err
	}
	if !approve && strings.TrimSpace(reason) == "" {
		return usagef("deny needs --reason")
	}
	c, err := sf.client(env)
	if err != nil {
		return err
	}
	body := gen.DecideApprovalJSONRequestBody{Purl: purl, Decision: gen.ApprovalDecisionDecisionDeny, By: name}
	if approve {
		body.Decision = gen.ApprovalDecisionDecisionApprove
	}
	if reason != "" {
		body.Reason = &reason
	}
	resp, err := c.DecideApprovalWithResponse(cmd.Context(), body)
	if err != nil {
		return callError(c.server, err)
	}
	if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
		return apiError(c.server, resp.StatusCode(), resp.Body)
	}
	if output == "json" {
		return writeOut(env.Stdout, string(resp.Body))
	}
	return writeOut(env.Stdout, fmt.Sprintf("%s %s by %s (%s)\n", resp.JSON200.Purl, resp.JSON200.State, name, resp.JSON200.Id))
}

func newRequest(env Env) *cobra.Command {
	var (
		sf     serverFlags
		output string
		as     string
		reason string
	)
	cmd := &cobra.Command{
		Use:   "request <purl@version>",
		Short: "Ask for a version to be approved",
		Long: "request asks approvers for a version before a build needs it: one an approval rule will keep out,\n" +
			"or one still in cooldown that is needed now. The control plane records the version and decides it;\n" +
			"approvers see the request in airlockctl pending.",
		Example: "  airlockctl request pkg:npm/left-pad@1.3.1 --as carol --reason \"fixes CVE-2026-1234\"",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkOutput(output); err != nil {
				return err
			}
			name, err := env.as(as)
			if err != nil {
				return err
			}
			if strings.TrimSpace(reason) == "" {
				return usagef("request needs --reason")
			}
			c, err := sf.client(env)
			if err != nil {
				return err
			}
			resp, err := c.RequestApprovalWithResponse(cmd.Context(), gen.RequestApprovalJSONRequestBody{Purl: args[0], By: name, Reason: reason})
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			if output == "json" {
				return writeOut(env.Stdout, string(resp.Body))
			}
			r := resp.JSON200
			msg := fmt.Sprintf("%s: approval request %s is %s\n", r.Purl, r.Id, r.State)
			if r.State == gen.ApprovalRequestStateOpen {
				msg += "Approvers see it in airlockctl pending.\n"
			}
			return writeOut(env.Stdout, msg)
		},
	}
	asFlag(cmd, &as)
	cmd.Flags().StringVar(&reason, "reason", "", "why the version is needed (required)")
	sf.register(cmd)
	outputFlag(cmd, &output)
	return cmd
}
