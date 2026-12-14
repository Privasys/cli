// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"fmt"
	"os"
	"strings"

	"github.com/Privasys/cli/internal/ratls"
)

// buildFormBody turns --field name=value and --file [field=]path into a
// multipart/form-data body and its Content-Type. A file names its field
// before an "=" only when that prefix could not be part of a path (no slash,
// backslash or colon); otherwise the field is the one the tool declares as
// "format": "binary" (declared), or "file" when it declares none. A tool
// declaring several file fields needs each --file to name its field.
func buildFormBody(fields, files, declared []string) ([]byte, string, error) {
	var ff []ratls.FormField
	for _, f := range fields {
		k, v, ok := strings.Cut(f, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return nil, "", fmt.Errorf("--field %q: expected name=value", f)
		}
		ff = append(ff, ratls.FormField{Name: k, Value: v})
	}
	var fs []ratls.FormFile
	total := int64(0)
	for _, f := range files {
		field, path := fileFieldOf(f)
		if field == "" {
			switch len(declared) {
			case 0:
				field = "file"
			case 1:
				field = declared[0]
			default:
				return nil, "", fmt.Errorf("--file %q: the tool takes several files (%s); name the field, as field=path", f, strings.Join(declared, ", "))
			}
		}
		st, err := os.Stat(path)
		if err != nil {
			return nil, "", fmt.Errorf("--file %s: %w", path, err)
		}
		if !st.Mode().IsRegular() {
			return nil, "", fmt.Errorf("--file %s: not a regular file", path)
		}
		if total += st.Size(); total > ratls.MaxMultipartBytes {
			return nil, "", fmt.Errorf("--file: the files exceed %d MiB, more than the CLI sends", ratls.MaxMultipartBytes>>20)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, "", fmt.Errorf("--file %s: %w", path, err)
		}
		fs = append(fs, ratls.FormFile{Field: field, Name: path, Data: data})
	}
	return ratls.BuildMultipart(ff, fs)
}

// fileFieldOf splits --file's [field=]path.
func fileFieldOf(s string) (field, path string) {
	if k, v, ok := strings.Cut(s, "="); ok && k != "" && !strings.ContainsAny(k, `/\:`) && v != "" {
		return k, v
	}
	return "", s
}
