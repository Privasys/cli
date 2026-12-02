// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

//go:build linux || darwin

package seckey

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// askPINOnTerminal reads the security key's PIN from the controlling
// terminal with echo off, so it works when stdin and stdout are redirected
// and never lands in a pipe or a log.
func askPINOnTerminal(retries int) (string, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", errors.New("the security key's PIN is read from a terminal, and none is attached")
	}
	defer tty.Close()
	fd := int(tty.Fd())
	old, err := unix.IoctlGetTermios(fd, ioctlGetTermios)
	if err != nil {
		return "", fmt.Errorf("read the PIN: %w", err)
	}
	quiet := *old
	quiet.Lflag &^= unix.ECHO
	quiet.Lflag |= unix.ICANON | unix.ISIG
	quiet.Iflag |= unix.ICRNL
	if err := unix.IoctlSetTermios(fd, ioctlSetTermios, &quiet); err != nil {
		return "", fmt.Errorf("read the PIN: %w", err)
	}
	defer unix.IoctlSetTermios(fd, ioctlSetTermios, old)
	// Ctrl-C or a termination signal at the prompt must not leave the
	// terminal without echo: restore it, then exit as the signal would.
	sigs := make(chan os.Signal, 1)
	done := make(chan struct{})
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer func() {
		signal.Stop(sigs)
		close(done)
	}()
	go func() {
		select {
		case <-sigs:
			unix.IoctlSetTermios(fd, ioctlSetTermios, old)
			fmt.Fprintln(tty)
			os.Exit(130)
		case <-done:
		}
	}()
	if retries > 0 && retries <= 3 {
		fmt.Fprintf(tty, "%d PIN attempts left before the key locks.\n", retries)
	}
	fmt.Fprint(tty, "Security key PIN: ")
	line, err := bufio.NewReader(tty).ReadString('\n')
	fmt.Fprintln(tty)
	if err != nil {
		return "", fmt.Errorf("read the PIN: %w", err)
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// notifyOnTerminal tells the user what the key waits for, on stderr.
func notifyOnTerminal(msg string) { fmt.Fprintln(os.Stderr, msg) }
