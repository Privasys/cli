// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/auth"
	"github.com/Privasys/cli/internal/config"
	"github.com/Privasys/cli/internal/output"
	"github.com/Privasys/cli/internal/ratls"
)

// rawOutput marks a command whose stdout is not a result to format: an app's
// own response or logs, a bare value made for $(...), a file's content, or a
// protocol. Every other command follows --format (TestEveryCommandFollowsFormat).
var rawOutput = map[string]string{"output": "raw"}

// emitDone reports a change that succeeded and has no record to show: one line
// for a person, the result object for --format json|yaml.
func emitDone(cmd *cobra.Command, env *Env, result map[string]interface{}, format string, a ...interface{}) error {
	if structured(env.Format) {
		return output.Emit(env.Format, result, nil)
	}
	if !env.Quiet {
		output.Success(cmd.OutOrStdout(), "%s", output.Clean(fmt.Sprintf(format, a...)))
	}
	return nil
}

func structured(format string) bool { return format == "json" || format == "yaml" }

// usageError is a command line that cannot be run as written.
type usageError struct{ msg string }

func (e *usageError) Error() string { return e.msg }

func usagef(format string, a ...interface{}) error { return &usageError{fmt.Sprintf(format, a...)} }

// notFoundError is a name or id that matches nothing.
type notFoundError struct{ msg string }

func (e *notFoundError) Error() string { return e.msg }

func notFoundf(format string, a ...interface{}) error {
	return &notFoundError{fmt.Sprintf(format, a...)}
}

// classify maps an error to its stable code (the "code" of a JSON error) and
// process exit code, so scripts and agents can branch on the failure class.
//
//	1 error, usage, attestation_refused   3 not_authenticated   4 not_authorized   5 not_found
//
// A refusal to send to an enclave that could not be verified is 1, whatever
// its message quotes (it may say an OID was "not found").
func classify(err error) (string, int) {
	var usage *usageError
	var missing *notFoundError
	var status *api.StatusError
	switch {
	case errors.Is(err, ratls.ErrRefused):
		return "attestation_refused", 1
	case errors.As(err, &usage):
		return "usage", 1
	case errors.Is(err, auth.ErrNotLoggedIn):
		return "not_authenticated", 3
	case errors.As(err, &missing):
		return "not_found", 5
	case errors.As(err, &status):
		switch status.Status {
		case http.StatusUnauthorized:
			return "not_authenticated", 3
		case http.StatusForbidden:
			return "not_authorized", 4
		case http.StatusNotFound:
			return "not_found", 5
		}
		return "error", 1
	}
	s := strings.ToLower(err.Error())
	switch {
	case strings.Contains(s, "not authenticated"):
		return "not_authenticated", 3
	case strings.Contains(s, "not authorized"):
		return "not_authorized", 4
	case strings.Contains(s, "404") || strings.Contains(s, "not found"):
		return "not_found", 5
	}
	return "error", 1
}

func exitCode(err error) int {
	_, code := classify(err)
	return code
}

// writeError reports a failed command on w (stderr): one line for a person,
// {"error":{"code","message"}} when a structured format was asked for. The
// message may quote an enclave or a server, so it is cleaned.
func writeError(w io.Writer, format string, err error) {
	msg := strings.TrimSpace(output.Clean(err.Error()))
	if structured(format) {
		code, _ := classify(err)
		body := map[string]interface{}{"code": code, "message": msg}
		var status *api.StatusError
		if errors.As(err, &status) {
			body["status"] = status.Status
			if reason := status.Code(); reason != "" && reason != msg {
				body["reason"] = reason
			}
		}
		_ = output.Write(w, format, map[string]interface{}{"error": body})
		return
	}
	fmt.Fprintln(w, "error: "+msg)
}

// askedFormat is the structured format the user asked for (--format, --json,
// PRIVASYS_FORMAT or the configuration), or "". Unlike the format of results,
// it does not turn to JSON because stdout is a pipe: an error is then still
// read by the person at the terminal.
func askedFormat(cmd *cobra.Command) string {
	format, err := flagFormat(cmd)
	if err != nil {
		return ""
	}
	if format == "" {
		f, err := config.Load()
		if err != nil {
			return ""
		}
		format = f.Active().Format
	}
	if structured(format) {
		return format
	}
	return ""
}

var formats = []string{"table", "json", "yaml"}

// flagFormat is the format the flags name, "" when they name none.
func flagFormat(cmd *cobra.Command) (string, error) {
	format, _ := cmd.Flags().GetString("format")
	if err := checkFormat("--format", format); err != nil {
		return "", err
	}
	if asJSON, _ := cmd.Flags().GetBool("json"); asJSON {
		if format != "" && format != "json" {
			return "", usagef("--json and --format %s ask for different formats", format)
		}
		return "json", nil
	}
	return format, nil
}

func checkFormat(where, format string) error {
	if format == "" {
		return nil
	}
	for _, f := range formats {
		if format == f {
			return nil
		}
	}
	return usagef("%s %q is not a format: use table, json or yaml", where, format)
}

// checkSubcommand refuses a misspelt subcommand (`apps lst`). Cobra does so
// only for the first level: below it, a group prints its help and succeeds.
func checkSubcommand(root *cobra.Command, args []string) error {
	cmd, rest, err := root.Find(args)
	if err != nil || cmd == root || cmd.Runnable() || !cmd.HasSubCommands() {
		return nil // cobra reports what is wrong, or there is nothing to check
	}
	if err := cmd.ParseFlags(rest); err != nil {
		return nil
	}
	words := cmd.Flags().Args()
	if len(words) == 0 {
		return nil
	}
	msg := fmt.Sprintf("unknown command %q for %q", words[0], cmd.CommandPath())
	if cmd.SuggestionsMinimumDistance <= 0 {
		cmd.SuggestionsMinimumDistance = 2
	}
	if near := cmd.SuggestionsFor(words[0]); len(near) > 0 {
		msg += "; did you mean " + strings.Join(near, " or ") + "?"
	} else {
		msg += fmt.Sprintf(" (see `%s --help`)", cmd.CommandPath())
	}
	return usagef("%s", msg)
}

// platformNote names the platform on stderr when it is not production, so a
// person never mistakes one for the other. Scripts and agents do not get it.
func platformNote(env *Env) {
	if env.Quiet || env.Cfg.Endpoint == config.DefaultEndpoint || !output.IsTTY(os.Stderr) || !stdoutIsTTY() {
		return
	}
	name := strings.TrimPrefix(env.Cfg.Endpoint, "https://")
	if config.IsTestEndpoint(env.Cfg.Endpoint) {
		name = "test platform"
	}
	fmt.Fprintln(os.Stderr, output.Amber("["+name+"]"))
}
