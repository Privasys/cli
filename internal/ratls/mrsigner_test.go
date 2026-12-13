// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package ratls

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	rc "enclave-os-mini/clients/go/ratls"
)

// Enclave OS Mini signs each build with a fresh key, so MRSIGNER identifies
// no Privasys enclave. A policy the CLI builds for an SGX enclave pins
// MRENCLAVE, never MRSIGNER, and a pin without MRENCLAVE is refused.
func TestAnSGXPolicyPinsMRENCLAVENeverMRSIGNER(t *testing.T) {
	mre := bytes.Repeat([]byte{0xab}, 32)
	m := Measurement{TEE: rc.TeeTypeSGX, MRENCLAVE: mre}
	if err := m.valid(); err != nil {
		t.Fatalf("a full SGX pin was refused: %v", err)
	}
	p := m.policy(rc.QuoteVerification{})
	if p.MRSIGNER != nil || !bytes.Equal(p.MRENCLAVE, mre) {
		t.Fatalf("policy MRENCLAVE %x MRSIGNER %x", p.MRENCLAVE, p.MRSIGNER)
	}
	if err := (Measurement{TEE: rc.TeeTypeSGX}).valid(); err == nil {
		t.Fatal("an SGX pin without MRENCLAVE was accepted")
	}
}

// No CLI code sets an MRSIGNER: a guard over every non-test Go file, so a
// policy pinned by MRSIGNER alone cannot creep in.
func TestNoCLICodePinsMRSIGNER(t *testing.T) {
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); name == ".git" || name == "node_modules" || name == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(b, []byte("MRSIGNER")) {
			t.Errorf("%s uses MRSIGNER: a Privasys SGX enclave is pinned by MRENCLAVE", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
