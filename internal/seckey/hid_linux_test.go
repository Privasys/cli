// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package seckey

import "testing"

func TestIsFIDO(t *testing.T) {
	// The FIDO HID report descriptor of a YubiKey 5 (FIDO interface).
	fido := []byte{0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01, 0x09, 0x20, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40, 0x81, 0x02, 0x09, 0x21, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40, 0x91, 0x02, 0xc0}
	// A keyboard: usage page 0x01 (generic desktop), usage 0x06.
	keyboard := []byte{0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0xc0}
	if !isFIDO(fido) {
		t.Fatal("the FIDO descriptor was not recognised")
	}
	if isFIDO(keyboard) || isFIDO(nil) || isFIDO([]byte{0x06, 0xd0}) {
		t.Fatal("a non-FIDO or truncated descriptor was taken for FIDO")
	}
	// Enumerating on a machine with no key must not fail.
	if _, err := linuxDevices(); err != nil {
		t.Fatal(err)
	}
}
