// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"sort"
	"strings"

	"github.com/spf13/cobra"
)

// group is a titled part of a command's help, its commands in reading order.
type group struct {
	title    string
	commands string
}

// helpGroups order the help of the two largest commands by what people come to
// do. TestEveryCommandHasAGroup fails on a command that is in none.
var helpGroups = map[string][]group{
	"privasys": {
		{"Your apps:", "apps attest dev instances volumes backups registry"},
		{"Keys and secrets:", "secrets vault key-policy"},
		{"Account and billing:", "account team billing oauth-clients"},
		{"This CLI:", "auth config agents mcp completion update version help"},
		{"For platform managers:", "enclaves"},
	},
	"privasys apps": {
		{"Everyday:", "list describe create deploy call logs attest stop delete"},
		{"Versions and upgrades:", "update upgrade versions upload builds deployments locations sizes"},
		{"Settings:", "configure action api mcp rename store-listing domains move"},
		{"Who can use it, and what it can reach:", "owners policy allowed-callers dependencies"},
		{"Data and its key:", "backup key export-key rotate-key measurements retire-measurement tcb-policy auto-migrate migrate-constellation vault-genesis"},
	},
}

// applyGroups puts the commands in their groups, in the order written above.
func applyGroups(root *cobra.Command) {
	cobra.EnableCommandSorting = false
	// Cobra makes these two when it runs; they go in the last group.
	root.InitDefaultHelpCmd()
	root.InitDefaultCompletionCmd()
	walk(root, func(c *cobra.Command) {
		// Taken out and put back: the order of adding is the order shown. A
		// command without groups keeps the alphabet.
		subs := map[string]*cobra.Command{}
		names := []string{}
		for _, s := range append([]*cobra.Command(nil), c.Commands()...) {
			subs[s.Name()] = s
			names = append(names, s.Name())
		}
		groups, ok := helpGroups[c.CommandPath()]
		if !ok {
			sort.Strings(names)
			for _, name := range names {
				c.RemoveCommand(subs[name])
				c.AddCommand(subs[name])
			}
			return
		}
		for _, g := range groups {
			c.AddGroup(&cobra.Group{ID: g.title, Title: g.title})
			for _, name := range strings.Fields(g.commands) {
				if s := subs[name]; s != nil {
					s.GroupID = g.title
					c.RemoveCommand(s)
					c.AddCommand(s)
				}
			}
		}
	})
}
