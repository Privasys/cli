// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
)

// metricsReadersLive says whether every runtime reads the policy's
// metrics_readers. Until then a document carrying it fails delivery on every
// host (the runtimes refuse unknown members), so the CLI never writes it; a
// stored one is still carried over.
const metricsReadersLive = false

var errMetricsReadersNotLive = errors.New("the usage dashboard's readers cannot be set yet: the app runtimes do not read them")

// maxMetricsReaders matches what the runtimes accept in one document.
const maxMetricsReaders = 50

// normaliseMetricsReaders trims and de-duplicates the subjects who may read an
// app's usage dashboard, in the owners' form: an opaque platform subject, so
// nothing but its shape is checked.
func normaliseMetricsReaders(in []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, raw := range in {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if len(s) > 256 || strings.IndexFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
			return nil, fmt.Errorf("%q is not a platform subject", raw)
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("name at least one subject, or use --clear-metrics-readers")
	}
	if len(out) > maxMetricsReaders {
		return nil, fmt.Errorf("at most %d readers per policy", maxMetricsReaders)
	}
	return out, nil
}
