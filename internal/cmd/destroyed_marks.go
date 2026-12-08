// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"context"
	"fmt"
	"io"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/idphttp"
	"github.com/Privasys/cli/internal/output"
	"github.com/Privasys/cli/internal/secrets"
)

// sourceGroup is the group a key is approved on, for secrets.KeyTarget.Source:
// its lost members are counted where the key owner's signed destroyed marks
// may count, each verified here against the identity provider's keys. The
// marks that count and the reasons others do not are written to w.
func sourceGroup(w io.Writer, env *Env, client *api.Client, d *api.VaultDirectory) *secrets.SourceGroup {
	issuer := env.Cfg.Issuer
	return &secrets.SourceGroup{
		Dir:      d,
		Issuer:   issuer,
		Audience: env.Cfg.PlatformAudience(),
		Keys: func(ctx context.Context) (secrets.TokenVerifier, error) {
			ks, err := idphttp.FetchKeySet(ctx, issuer)
			if err != nil {
				return nil, err
			}
			return ks.VerifySigned, nil
		},
		Report: func(counted []secrets.DestroyedMember, refused []string) {
			for _, r := range refused {
				fmt.Fprintln(w, "warning: "+output.Cell(r))
			}
			for _, m := range counted {
				fmt.Fprintln(w, destroyedLine(m))
			}
		},
		Tell: client.TellLost,
	}
}

// destroyedLine is how a counted mark is shown to the approver.
func destroyedLine(m secrets.DestroyedMember) string {
	name := safeAccountName(m.Name)
	if name == "" {
		name = m.Endpoint
	}
	return fmt.Sprintf("%s: destroyed, per your statement of %s", name, m.StatedAt.UTC().Format("2006-01-02 15:04 UTC"))
}
