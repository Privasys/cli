// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

//go:build !windows && !linux && !darwin

package seckey

// New returns the platform's security key access: none on this platform.
func New() (Key, error) { return nil, ErrUnsupported }
