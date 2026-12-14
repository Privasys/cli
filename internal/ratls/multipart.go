// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package ratls

import (
	"bytes"
	"errors"
	"fmt"
	"mime"
	"mime/multipart"
	"net/textproto"
	"path/filepath"
	"sort"
	"strings"
)

// MultipartContentType is the content type a container tool declares in its
// manifest (x-privasys.content_type) when it takes a multipart/form-data
// body: form fields, and files under the properties its input schema marks
// "format": "binary".
const MultipartContentType = "multipart/form-data"

// MaxMultipartBytes caps a multipart body the CLI builds: it is sent whole,
// from memory. An app's own limit (25 MiB for speech-to-text, say) is the
// app's to enforce.
const MaxMultipartBytes = 100 << 20

// FormFile is one file part of a multipart body.
type FormFile struct {
	Field       string // the form field it is sent as
	Name        string // the file name sent with it (no directories)
	ContentType string // "" means guessed from Name, else application/octet-stream
	Data        []byte
}

// FormField is one plain form field.
type FormField struct {
	Name, Value string
}

var quoteEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`)

// BuildMultipart builds a multipart/form-data body from fields (in order)
// then files, and returns it with its Content-Type (with the boundary). Names
// carrying a line break or a NUL are refused: they would end the part's
// headers.
func BuildMultipart(fields []FormField, files []FormFile) ([]byte, string, error) {
	if len(fields) == 0 && len(files) == 0 {
		return nil, "", errors.New("a multipart body needs at least one field or file")
	}
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	total := 0
	for _, f := range fields {
		if err := partName("field", f.Name); err != nil {
			return nil, "", err
		}
		if err := w.WriteField(f.Name, f.Value); err != nil {
			return nil, "", err
		}
		total += len(f.Value)
	}
	for _, f := range files {
		if err := partName("file field", f.Field); err != nil {
			return nil, "", err
		}
		name := filepath.Base(strings.ReplaceAll(f.Name, `\`, "/"))
		if name == "." || name == "/" || name == "" {
			name = "file"
		}
		if err := partName("file name", name); err != nil {
			return nil, "", err
		}
		ct := f.ContentType
		if ct == "" {
			ct = mime.TypeByExtension(strings.ToLower(filepath.Ext(name)))
		}
		if ct == "" {
			ct = "application/octet-stream"
		}
		if strings.ContainsAny(ct, "\r\n\x00") {
			return nil, "", errors.New("a file's content type holds a line break or a NUL")
		}
		total += len(f.Data)
		if total > MaxMultipartBytes {
			return nil, "", fmt.Errorf("the body would exceed %d MiB, more than the CLI sends", MaxMultipartBytes>>20)
		}
		h := textproto.MIMEHeader{}
		h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="%s"; filename="%s"`, quoteEscaper.Replace(f.Field), quoteEscaper.Replace(name)))
		h.Set("Content-Type", ct)
		pw, err := w.CreatePart(h)
		if err != nil {
			return nil, "", err
		}
		if _, err := pw.Write(f.Data); err != nil {
			return nil, "", err
		}
	}
	if err := w.Close(); err != nil {
		return nil, "", err
	}
	return buf.Bytes(), w.FormDataContentType(), nil
}

func partName(what, s string) error {
	if s == "" {
		return fmt.Errorf("a %s has no name", what)
	}
	if strings.ContainsAny(s, "\r\n\x00") {
		return fmt.Errorf("a %s name holds a line break", what)
	}
	return nil
}

// MultipartTool reports whether the container tool at path declares a
// multipart body (x-privasys.content_type "multipart/form-data"), and the
// properties of its input schema marked "format": "binary", which are sent
// as files.
func MultipartTool(app map[string]interface{}, path string) (fileFields []string, ok bool) {
	mcp, _ := app["container_mcp"].(map[string]interface{})
	tools, _ := mcp["tools"].([]interface{})
	for _, t := range tools {
		tm, _ := t.(map[string]interface{})
		ep, _ := tm["endpoint"].(string)
		if ep == "" || !samePath(path, ep) {
			continue
		}
		xp, _ := tm["x-privasys"].(map[string]interface{})
		if xp == nil {
			xp, _ = tm["x_privasys"].(map[string]interface{})
		}
		ct, _ := xp["content_type"].(string)
		if mt, _, err := mime.ParseMediaType(ct); err != nil || mt != MultipartContentType {
			return nil, false
		}
		schema, _ := tm["inputSchema"].(map[string]interface{})
		if schema == nil {
			schema, _ = tm["input_schema"].(map[string]interface{})
		}
		props, _ := schema["properties"].(map[string]interface{})
		for name, p := range props {
			pm, _ := p.(map[string]interface{})
			if f, _ := pm["format"].(string); f == "binary" {
				fileFields = append(fileFields, name)
			}
		}
		sort.Strings(fileFields)
		return fileFields, true
	}
	return nil, false
}
