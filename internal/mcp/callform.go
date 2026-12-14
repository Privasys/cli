// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package mcp

import (
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/Privasys/cli/internal/ratls"
)

// hasForm reports whether apps_call was given a multipart body.
func hasForm(args map[string]interface{}) bool {
	return args["form"] != nil || args["files"] != nil
}

// formBody builds apps_call's multipart/form-data body from `form` (string
// fields) and `files` (each its bytes in base64: the MCP server reads no
// local file for an agent). A file names its field, or takes the one the
// tool declares "format": "binary" (declared), or "file" when it declares
// none.
func formBody(args map[string]interface{}, declared []string) ([]byte, string, error) {
	var fields []ratls.FormField
	if args["form"] != nil {
		fm, ok := args["form"].(map[string]interface{})
		if !ok {
			return nil, "", errors.New("form must be an object of string fields")
		}
		for k, v := range fm {
			s, ok := v.(string)
			if !ok {
				return nil, "", fmt.Errorf("form field %q must be a string", k)
			}
			fields = append(fields, ratls.FormField{Name: k, Value: s})
		}
		sort.Slice(fields, func(i, j int) bool { return fields[i].Name < fields[j].Name })
	}
	var files []ratls.FormFile
	if args["files"] != nil {
		list, ok := args["files"].([]interface{})
		if !ok {
			return nil, "", errors.New("files must be an array")
		}
		total := 0
		for i, it := range list {
			m, ok := it.(map[string]interface{})
			if !ok {
				return nil, "", fmt.Errorf("files[%d] must be an object", i)
			}
			str := func(k string) string { s, _ := m[k].(string); return s }
			b64 := str("content_base64")
			if b64 == "" {
				return nil, "", fmt.Errorf("files[%d] has no content_base64", i)
			}
			if total += base64.StdEncoding.DecodedLen(len(b64)); total > ratls.MaxMultipartBytes {
				return nil, "", fmt.Errorf("the files exceed %d MiB", ratls.MaxMultipartBytes>>20)
			}
			data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
			if err != nil {
				return nil, "", fmt.Errorf("files[%d].content_base64: %w", i, err)
			}
			field := str("field")
			if field == "" {
				switch len(declared) {
				case 0:
					field = "file"
				case 1:
					field = declared[0]
				default:
					return nil, "", fmt.Errorf("files[%d]: the tool takes several files (%s); name the field", i, strings.Join(declared, ", "))
				}
			}
			files = append(files, ratls.FormFile{Field: field, Name: str("filename"), ContentType: str("content_type"), Data: data})
		}
	}
	return ratls.BuildMultipart(fields, files)
}
