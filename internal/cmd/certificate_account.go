// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/output"
)

const certAccountFlag = "accept-new-certificate-account"

// certAccount is the owner's decision on the new certificate account that a key
// change gives an app with its own domains. One value covers one command: the
// platform is asked without an acceptance first, so the domains are always
// shown before it is sent, and an acceptance holds for the command's later
// calls.
type certAccount struct {
	cmd      *cobra.Command
	env      *Env
	named    []string // the domains the flag accepts
	accepted []string // the domains shown and accepted
}

func addCertAccountFlag(cmd *cobra.Command, named *[]string) {
	cmd.Flags().StringSliceVar(named, certAccountFlag, nil,
		"accept, for these domains of the app (comma-separated), that the new key gives them a new certificate account; --yes does not")
}

// certAccountError is a key change not made because the new certificate account
// was not accepted.
type certAccountError struct{ domains []string }

func (e *certAccountError) Error() string {
	return fmt.Sprintf("the app's key was not changed: the new certificate account was not accepted for %s. "+
		"Once its owner has decided to go on, add %s", strings.Join(e.domains, ", "), certAccountArg(e.domains))
}

func certAccountArg(domains []string) string {
	return "--" + certAccountFlag + " " + strings.Join(domains, ",")
}

// change makes a key change, and makes it again with the acceptance once the
// owner has given it.
func (c *certAccount) change(call func(accepted bool) error) error {
	err := call(len(c.accepted) > 0)
	domains, refused := api.NewCertificateAccountDomains(err)
	if !refused || len(c.accepted) > 0 {
		return err
	}
	if err := c.accept(domains); err != nil {
		return err
	}
	c.accepted = domains
	return call(true)
}

// accept shows the domains and the effect, whatever the format or --quiet, then
// takes the flag's answer when it names every one of them, or asks.
func (c *certAccount) accept(domains []string) error {
	w := c.cmd.ErrOrStderr()
	fmt.Fprintln(w, "This changes the app's key, so from its next restart the app has a new certificate account for:")
	for _, d := range domains {
		fmt.Fprintln(w, "  "+output.VisibleLine(d))
	}
	fmt.Fprintln(w, "Where a CAA record pins the account (accounturi), the certificate cannot be renewed until the record")
	fmt.Fprintln(w, "has the new value, which `privasys apps domains list` shows shortly after that restart.")
	fmt.Fprintln(w, "The current certificate works until it expires.")
	if namesAll(c.named, domains) {
		return nil
	}
	// Stdin too: a person answers this, not a piped `yes`.
	if c.env.NoInput || !stdoutIsTTY() || !isTTY(os.Stdin) {
		return &certAccountError{domains}
	}
	ok, err := confirm(c.cmd, c.env, "Go on with a new certificate account for these domains?")
	if err != nil {
		return err
	}
	if !ok {
		return &certAccountError{domains}
	}
	return nil
}

func namesAll(named, domains []string) bool {
	has := map[string]bool{}
	for _, n := range named {
		has[strings.ToLower(strings.TrimSpace(n))] = true
	}
	for _, d := range domains {
		if !has[strings.ToLower(d)] {
			return false
		}
	}
	return true
}
