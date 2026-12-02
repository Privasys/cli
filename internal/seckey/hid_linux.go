// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

//go:build linux

package seckey

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// FIDO security keys on Linux, through hidraw: each /dev/hidrawN whose report
// descriptor declares the FIDO usage page (0xF1D0, usage 0x01). Most
// distributions give the logged-in user access to FIDO keys (systemd tags
// them for it); where they do not, libfido2's udev rules grant it.

// New returns access to the security keys plugged in, over CTAP2.
func New() (Key, error) {
	return ctapKey{devices: linuxDevices, askPIN: askPINOnTerminal, notify: notifyOnTerminal}, nil
}

// isFIDO reads a HID report descriptor's first usage page and usage.
func isFIDO(desc []byte) bool {
	var page, usage uint32
	havePage, haveUsage := false, false
	for i := 0; i < len(desc); {
		b := desc[i]
		if b == 0xFE { // a long item: skip it
			if i+1 >= len(desc) {
				return false
			}
			i += 3 + int(desc[i+1])
			continue
		}
		size := int(b & 0x03)
		if size == 3 {
			size = 4
		}
		if i+1+size > len(desc) {
			return false
		}
		var v uint32
		for j := 0; j < size; j++ {
			v |= uint32(desc[i+1+j]) << (8 * j)
		}
		switch b & 0xFC {
		case 0x04: // Usage Page (global)
			if !havePage {
				page, havePage = v, true
			}
		case 0x08: // Usage (local)
			if !haveUsage {
				usage, haveUsage = v, true
			}
		}
		if havePage && haveUsage {
			break
		}
		i += 1 + size
	}
	return havePage && haveUsage && page == 0xF1D0 && usage == 0x01
}

func linuxDevices() ([]hidDevice, error) {
	descs, err := filepath.Glob("/sys/class/hidraw/hidraw*/device/report_descriptor")
	if err != nil {
		return nil, err
	}
	var devs []hidDevice
	denied := false
	for _, p := range descs {
		desc, err := os.ReadFile(p)
		if err != nil || !isFIDO(desc) {
			continue
		}
		name := filepath.Base(filepath.Dir(filepath.Dir(p)))
		fd, err := unix.Open("/dev/"+name, unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
				denied = true
			}
			continue
		}
		// A non-blocking descriptor joins Go's poller, so reads can time out.
		devs = append(devs, &hidraw{f: os.NewFile(uintptr(fd), "/dev/"+name)})
	}
	if len(devs) == 0 && denied {
		return nil, errors.New("a security key is plugged in but this user may not open it: install your distribution's libfido2 udev rules (often the package libfido2-1 or libu2f-udev) and plug the key in again")
	}
	return devs, nil
}

type hidraw struct{ f *os.File }

func (h *hidraw) Write(report []byte) error {
	// hidraw takes the report id first: 0, as FIDO reports are unnumbered.
	b := append([]byte{0}, report...)
	if _, err := h.f.Write(b); err != nil {
		return fmt.Errorf("write to the security key: %w", err)
	}
	return nil
}

func (h *hidraw) Read(timeout time.Duration) ([]byte, error) {
	if err := h.f.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}
	b := make([]byte, reportSize)
	n, err := h.f.Read(b)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return nil, errTimeout
	}
	if err != nil {
		return nil, fmt.Errorf("read from the security key: %w", err)
	}
	return b[:n], nil
}

func (h *hidraw) Close() error { return h.f.Close() }
