// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package ratls

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"strings"
	"testing"
)

// A body the CLI builds parses back, with every field and file intact and
// each file's name, field and type.
func TestBuildMultipartRoundTrip(t *testing.T) {
	audio := []byte("RIFF\x00\x01\x02 not really a wav \r\n--boundary-like\r\n")
	body, ct, err := BuildMultipart(
		[]FormField{{"model", "whisper-large"}, {"language", "en"}},
		[]FormFile{{Field: "file", Name: `C:\clips\a "quoted".wav`, Data: audio}})
	if err != nil {
		t.Fatal(err)
	}
	mt, params, err := mime.ParseMediaType(ct)
	if err != nil || mt != "multipart/form-data" || params["boundary"] == "" {
		t.Fatalf("content type %q: %v", ct, err)
	}
	r := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	got := map[string]string{}
	for {
		p, err := r.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(p)
		if p.FileName() != "" {
			if p.FileName() != `a "quoted".wav` || p.Header.Get("Content-Type") != "audio/wav" && p.Header.Get("Content-Type") != "audio/x-wav" && p.Header.Get("Content-Type") != "audio/vnd.wave" {
				t.Errorf("file part: name %q type %q", p.FileName(), p.Header.Get("Content-Type"))
			}
			if !bytes.Equal(b, audio) {
				t.Error("the file's bytes changed")
			}
		}
		got[p.FormName()] = string(b)
	}
	if got["model"] != "whisper-large" || got["language"] != "en" || got["file"] != string(audio) {
		t.Errorf("parts = %q", got)
	}
}

func TestBuildMultipartRefusals(t *testing.T) {
	cases := map[string]struct {
		fields []FormField
		files  []FormFile
	}{
		"nothing":               {},
		"field name line break": {fields: []FormField{{"a\r\nX-Evil: 1", "v"}}},
		"empty field name":      {fields: []FormField{{"", "v"}}},
		"file field line break": {files: []FormFile{{Field: "f\n", Name: "a.wav", Data: []byte("x")}}},
		"file name line break":  {files: []FormFile{{Field: "f", Name: "a\r\n.wav", Data: []byte("x")}}},
		"content type break":    {files: []FormFile{{Field: "f", Name: "a", ContentType: "a/b\r\nX: y", Data: []byte("x")}}},
		"content type NUL":      {files: []FormFile{{Field: "f", Name: "a", ContentType: "a/b\x00", Data: []byte("x")}}},
		"too big":               {files: []FormFile{{Field: "f", Name: "a", Data: make([]byte, MaxMultipartBytes+1)}}},
	}
	for name, c := range cases {
		if _, _, err := BuildMultipart(c.fields, c.files); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// No extension and no type: octet-stream; a path keeps only its base name.
	body, _, err := BuildMultipart(nil, []FormFile{{Field: "f", Name: "/tmp/dir/blob", Data: []byte("x")}})
	if err != nil || !strings.Contains(string(body), `filename="blob"`) || !strings.Contains(string(body), "application/octet-stream") || strings.Contains(string(body), "/tmp/dir") {
		t.Errorf("default name and type: %q %v", body, err)
	}
}

// The tool's manifest says whether it takes multipart and which properties
// are files.
func TestMultipartTool(t *testing.T) {
	var app map[string]interface{}
	_ = json.Unmarshal([]byte(`{"container_mcp":{"tools":[
		{"name":"transcribe","endpoint":"/v1/audio/transcriptions","x-privasys":{"content_type":"multipart/form-data"},
		 "inputSchema":{"type":"object","properties":{"file":{"type":"string","format":"binary"},"model":{"type":"string"},"language":{"type":"string"}}}},
		{"name":"two","endpoint":"/two","x_privasys":{"content_type":"multipart/form-data; charset=utf-8"},
		 "input_schema":{"properties":{"b":{"format":"binary"},"a":{"format":"binary"}}}},
		{"name":"rerank","endpoint":"/v1/rerank","inputSchema":{"properties":{"file":{"format":"binary"}}}}
	]}}`), &app)
	if f, ok := MultipartTool(app, "/v1/audio/transcriptions/"); !ok || len(f) != 1 || f[0] != "file" {
		t.Errorf("transcribe: %v %v", f, ok)
	}
	if f, ok := MultipartTool(app, "/two"); !ok || strings.Join(f, ",") != "a,b" {
		t.Errorf("two: %v %v", f, ok)
	}
	if _, ok := MultipartTool(app, "/v1/rerank"); ok {
		t.Error("a JSON tool is multipart")
	}
	if _, ok := MultipartTool(app, "/unknown"); ok {
		t.Error("an undeclared path is multipart")
	}
}
