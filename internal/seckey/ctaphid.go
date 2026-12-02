// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package seckey

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// CTAPHID (FIDO CTAP 2.1, §11.2): the framing of CTAP messages over USB HID,
// used where the platform has no WebAuthn API a command-line tool can use
// with the vaults' relying party (Linux and macOS).

const (
	reportSize = 64

	hidInit      = 0x86
	hidCBOR      = 0x90
	hidCancel    = 0x91
	hidKeepalive = 0xBB
	hidError     = 0xBF

	capCBOR = 0x04

	broadcastCID = 0xffffffff
)

// hidDevice is one FIDO HID interface: whole 64-byte reports in and out.
type hidDevice interface {
	// Write sends one output report (64 bytes, no report id).
	Write(report []byte) error
	// Read returns one input report, or an error after timeout.
	Read(timeout time.Duration) ([]byte, error)
	Close() error
}

// channel is a CTAPHID channel allocated on a device.
type channel struct {
	dev hidDevice
	cid uint32
}

var errTimeout = errors.New("the security key did not answer in time")

// openChannel allocates a channel with CTAPHID_INIT and checks the device
// speaks CTAP2.
func openChannel(dev hidDevice) (*channel, error) {
	nonce := make([]byte, 8)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	c := &channel{dev: dev, cid: broadcastCID}
	if err := c.send(hidInit, nonce); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		cmd, data, err := c.receive(deadline)
		if err != nil {
			return nil, err
		}
		// Answers to someone else's INIT on the broadcast channel carry
		// another nonce: skip them.
		if cmd != hidInit || len(data) < 17 || !bytes.Equal(data[:8], nonce) {
			continue
		}
		c.cid = binary.BigEndian.Uint32(data[8:12])
		if data[16]&capCBOR == 0 {
			return nil, errors.New("this security key does not support FIDO2 (CTAP2); a FIDO2 key is needed")
		}
		return c, nil
	}
}

// send writes one CTAPHID message, split into an initialisation packet and
// continuation packets.
func (c *channel) send(cmd byte, data []byte) error {
	if len(data) > reportSize-7+128*(reportSize-5) {
		return errors.New("the message is too long for the security key")
	}
	p := make([]byte, reportSize)
	binary.BigEndian.PutUint32(p[0:4], c.cid)
	p[4] = cmd
	binary.BigEndian.PutUint16(p[5:7], uint16(len(data)))
	n := copy(p[7:], data)
	if err := c.dev.Write(p); err != nil {
		return err
	}
	data = data[n:]
	for seq := byte(0); len(data) > 0; seq++ {
		p = make([]byte, reportSize)
		binary.BigEndian.PutUint32(p[0:4], c.cid)
		p[4] = seq
		n = copy(p[5:], data)
		if err := c.dev.Write(p); err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

// receive reads one whole CTAPHID message on this channel. Packets for other
// channels are skipped.
func (c *channel) receive(deadline time.Time) (byte, []byte, error) {
	var (
		cmd  byte
		want int
		got  []byte
		seq  byte
		init bool
	)
	for {
		left := time.Until(deadline)
		if left <= 0 {
			return 0, nil, errTimeout
		}
		p, err := c.dev.Read(left)
		if err != nil {
			return 0, nil, err
		}
		if len(p) < reportSize || binary.BigEndian.Uint32(p[0:4]) != c.cid {
			continue
		}
		if !init {
			if p[4]&0x80 == 0 {
				continue // a stray continuation packet
			}
			cmd = p[4]
			want = int(binary.BigEndian.Uint16(p[5:7]))
			got = append(got, p[7:min(reportSize, 7+want)]...)
			init = true
		} else {
			if p[4] != seq {
				return 0, nil, errors.New("the security key sent packets out of order")
			}
			seq++
			got = append(got, p[5:min(reportSize, 5+want-len(got))]...)
		}
		if len(got) >= want {
			return cmd, got, nil
		}
	}
}

// keepaliveUP is the status of a keepalive while the key waits for a touch.
const keepaliveUP = 2

// cbor sends a CTAP2 command and returns its status and CBOR answer. While
// the key waits for a touch it sends keepalives, and onTouch is called once.
func (c *channel) cbor(command byte, params []byte, timeout time.Duration, onTouch func()) (byte, []byte, error) {
	if err := c.send(hidCBOR, append([]byte{command}, params...)); err != nil {
		return 0, nil, err
	}
	deadline := time.Now().Add(timeout)
	touched := false
	for {
		cmd, data, err := c.receive(deadline)
		if errors.Is(err, errTimeout) {
			_ = c.send(hidCancel, nil)
		}
		if err != nil {
			return 0, nil, err
		}
		switch cmd {
		case hidKeepalive:
			if len(data) > 0 && data[0] == keepaliveUP && !touched {
				touched = true
				if onTouch != nil {
					onTouch()
				}
			}
		case hidError:
			code := byte(0)
			if len(data) > 0 {
				code = data[0]
			}
			return 0, nil, fmt.Errorf("the security key refused the message (CTAPHID error 0x%02x)", code)
		case hidCBOR:
			if len(data) == 0 {
				return 0, nil, errors.New("the security key sent an empty answer")
			}
			return data[0], data[1:], nil
		}
	}
}
