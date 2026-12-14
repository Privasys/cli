// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package mcp

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestFormBody(t *testing.T) {
	audio := base64.StdEncoding.EncodeToString([]byte("audio bytes"))
	args := map[string]interface{}{
		"form":  map[string]interface{}{"model": "whisper", "language": "en"},
		"files": []interface{}{map[string]interface{}{"filename": "a.wav", "content_base64": audio}},
	}
	body, ct, err := formBody(args, []string{"file"})
	if err != nil || !strings.HasPrefix(ct, "multipart/form-data") {
		t.Fatalf("%v %q", err, ct)
	}
	s := string(body)
	if !strings.Contains(s, `name="file"; filename="a.wav"`) || !strings.Contains(s, "audio bytes") || strings.Index(s, `name="language"`) > strings.Index(s, `name="model"`) {
		t.Errorf("body = %q", s)
	}
	refused := []map[string]interface{}{
		{"form": "model=whisper"},
		{"form": map[string]interface{}{"n": 3}},
		{"files": map[string]interface{}{}},
		{"files": []interface{}{"a.wav"}},
		{"files": []interface{}{map[string]interface{}{"filename": "a.wav"}}},
		{"files": []interface{}{map[string]interface{}{"filename": "a.wav", "content_base64": "%%%"}}},
		{"files": []interface{}{map[string]interface{}{"filename": "/etc/passwd", "content_base64": ""}}},
	}
	for _, a := range refused {
		if _, _, err := formBody(a, nil); err == nil {
			t.Errorf("accepted %v", a)
		}
	}
	// Several declared file fields need each file to name one.
	if _, _, err := formBody(map[string]interface{}{"files": []interface{}{map[string]interface{}{"filename": "a", "content_base64": audio}}}, []string{"a", "b"}); err == nil {
		t.Error("an unnamed file was accepted with two declared fields")
	}
	if !hasForm(args) || hasForm(map[string]interface{}{"data": 1}) {
		t.Error("hasForm")
	}
}
