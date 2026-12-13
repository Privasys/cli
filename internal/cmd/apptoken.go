// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
)

// maxStdinToken caps what --token-stdin reads: a token is a few kilobytes.
const maxStdinToken = 64 << 10

// argvTokenWarning is said when --token carries the token itself: the command
// line of a running process can be read by other processes and is kept in
// shell history.
const argvTokenWarning = "warning: a token given with --token is visible in the process list and shell history; pipe it with --token-stdin instead"

// readStdinToken reads the token --token-stdin names: one line from r, at most
// maxStdinToken bytes, surrounding whitespace removed. Nothing else may be on
// it: a token has no spaces or line breaks, so anything more is a mistake
// (two tokens, or a JSON body meant for --data) and nothing is sent.
// There is deliberately no environment variable for this: a token exported in
// the shell would be sent to the code of every app called from it.
func readStdinToken(r io.Reader) (string, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxStdinToken+1))
	if err != nil {
		return "", fmt.Errorf("--token-stdin: read stdin: %w", err)
	}
	if len(b) > maxStdinToken {
		return "", fmt.Errorf("--token-stdin: more than %d bytes on stdin; nothing was sent", maxStdinToken)
	}
	tok := string(bytes.TrimSpace(b))
	if tok == "" {
		return "", errors.New("--token-stdin: stdin held no token; nothing was sent")
	}
	if strings.ContainsAny(tok, " \t\r\n") {
		return "", errors.New("--token-stdin: stdin held more than one token (spaces or line breaks); nothing was sent")
	}
	return tok, nil
}

// appTokenFlags resolves --token and --token-stdin into the token to present,
// "" when neither is given. Only one may be given, and --token-stdin cannot
// share stdin with --data -.
func appTokenFlags(token string, fromStdin bool, data string, stdin io.Reader, warn io.Writer) (string, error) {
	switch {
	case fromStdin && token != "":
		return "", errors.New("--token and --token-stdin name two tokens; give one")
	case fromStdin && data == "-":
		return "", errors.New("--token-stdin and --data - both read stdin; give the body with --data @file")
	case fromStdin:
		return readStdinToken(stdin)
	case token != "":
		fmt.Fprintln(warn, argvTokenWarning)
	}
	return token, nil
}
