// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"context"
	"regexp"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/output"
)

// Completion of the names a command takes (`privasys completion --help` says
// how to turn it on). What a command takes is read from its own usage line, so
// a new command with an <app> completes without a line of code here.

// completers list the values of one placeholder, as name then description.
var completers = map[string]func(context.Context, *api.Client) ([][2]string, error){
	"<app>": func(ctx context.Context, c *api.Client) ([][2]string, error) {
		return named(c.ListApps(ctx))("name", "display_name")
	},
	"<instance>": func(ctx context.Context, c *api.Client) ([][2]string, error) {
		return named(c.ListInstances(ctx))("name", "status")
	},
	"<volume-id>": func(ctx context.Context, c *api.Client) ([][2]string, error) {
		return named(c.ListVolumes(ctx))("id", "name")
	},
	"<vault-id>": func(ctx context.Context, c *api.Client) ([][2]string, error) {
		return named(c.ListVaults(ctx))("id", "name")
	},
}

func named(list []map[string]interface{}, err error) func(value, description string) ([][2]string, error) {
	return func(value, description string) ([][2]string, error) {
		out := make([][2]string, 0, len(list))
		for _, m := range list {
			out = append(out, [2]string{output.Str(m, value), output.Str(m, description)})
		}
		return out, err
	}
}

// completionTimeout bounds how long a press of TAB waits for the list.
var completionTimeout = 4 * time.Second

// addCompletion gives every command the completion of its placeholders.
func addCompletion(root *cobra.Command) {
	_ = root.RegisterFlagCompletionFunc("format", cobra.FixedCompletions(formats, cobra.ShellCompDirectiveNoFileComp))
	walk(root, func(c *cobra.Command) {
		if !c.Runnable() || c.ValidArgsFunction != nil || len(c.ValidArgs) > 0 {
			return
		}
		places, repeats := placeholders(c.Use)
		known := false
		for _, p := range places {
			known = known || completers[p] != nil
		}
		if !known {
			return
		}
		c.ValidArgsFunction = func(cmd *cobra.Command, args []string, typed string) ([]string, cobra.ShellCompDirective) {
			i := len(args)
			if i >= len(places) {
				if !repeats || len(places) == 0 {
					return nil, cobra.ShellCompDirectiveNoFileComp
				}
				i = len(places) - 1
			}
			list := completers[places[i]]
			if list == nil {
				// Not a name we know: a file is as good a guess as any.
				return nil, cobra.ShellCompDirectiveDefault
			}
			return completeNames(cmd, list, args, typed), cobra.ShellCompDirectiveNoFileComp
		}
	})
}

// completeNames asks the platform, quietly: without a sign-in, a network or an
// answer in time there is simply nothing to offer.
func completeNames(cmd *cobra.Command, list func(context.Context, *api.Client) ([][2]string, error), args []string, typed string) []string {
	env, err := loadEnv(cmd)
	if err != nil {
		return nil
	}
	if cmd.Context() == nil {
		cmd.SetContext(context.Background())
	}
	// The sign-in may be refreshed here, and the identity provider spends the
	// old token as it answers. Giving up before the new one is saved would sign
	// the user out, so only the listing is hurried.
	client, err := apiClient(cmd, env)
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(cmd.Context(), completionTimeout)
	defer cancel()
	values, err := list(ctx, client)
	if err != nil {
		return nil
	}
	return offer(values, args, typed)
}

// safeValue is a value a shell can insert as it is. Names are chosen by
// people, and some shells evaluate what completion gives them.
var safeValue = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

func offer(values [][2]string, args []string, typed string) []string {
	given := map[string]bool{}
	for _, a := range args {
		given[a] = true
	}
	var out []string
	for _, v := range values {
		if !safeValue.MatchString(v[0]) || given[v[0]] || !strings.HasPrefix(v[0], typed) {
			continue
		}
		if d := output.Cell(v[1]); d != "" && d != v[0] {
			out = append(out, v[0]+"\t"+d)
		} else {
			out = append(out, v[0])
		}
	}
	return out
}

// placeholders are the positional arguments a usage line names, in order, up
// to its first flag, and whether the last one may be repeated.
func placeholders(use string) (places []string, repeats bool) {
	for _, w := range strings.Fields(use)[1:] {
		if strings.HasPrefix(strings.TrimLeft(w, "[("), "-") {
			break
		}
		if strings.HasSuffix(w, "...]") {
			repeats = true
			continue
		}
		places = append(places, w)
	}
	return places, repeats
}

func walk(c *cobra.Command, f func(*cobra.Command)) {
	f(c)
	for _, sub := range c.Commands() {
		walk(sub, f)
	}
}
