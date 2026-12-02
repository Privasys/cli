// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package output

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// These format values for people, in tables only. Structured output keeps the
// exact values.

var now = time.Now

// Ago is an RFC 3339 time as a person says it ("3 hours ago"), "" when empty,
// and the value itself when it is not a time.
func Ago(ts string) string {
	if ts == "" {
		return ""
	}
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return ts
	}
	d := now().Sub(t)
	future := d < 0
	if future {
		d = -d
	}
	var s string
	switch {
	case d < time.Minute:
		if future {
			return "in under a minute"
		}
		return "just now"
	case d < time.Hour:
		s = count(int(d/time.Minute), "minute")
	case d < 48*time.Hour:
		s = count(int(d/time.Hour), "hour")
	case d < 60*24*time.Hour:
		s = count(int(d/(24*time.Hour)), "day")
	case d < 730*24*time.Hour:
		s = count(int(d/(30*24*time.Hour)), "month")
	default:
		s = count(int(d/(365*24*time.Hour)), "year")
	}
	if future {
		return "in " + s
	}
	return s + " ago"
}

// When is an RFC 3339 time with its date: "2026-12-02 15:34 UTC (3 hours ago)".
func When(ts string) string {
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return ts
	}
	return t.UTC().Format("2006-01-02 15:04 UTC") + " (" + Ago(ts) + ")"
}

func count(n int, unit string) string {
	if n == 1 {
		return "1 " + unit
	}
	return fmt.Sprintf("%d %ss", n, unit)
}

// Number is a number with thousands separators and at most two decimals.
func Number(v float64) string {
	s := strconv.FormatFloat(math.Abs(v), 'f', 2, 64)
	s = strings.TrimSuffix(strings.TrimRight(s, "0"), ".")
	return sign(v, s) + group(s)
}

// Money is an amount of credits in pounds (a credit is a millionth of a
// pound). An amount under a penny keeps the digits that make it non-zero.
func Money(credits float64) string {
	v := math.Abs(credits) / 1_000_000
	s := strconv.FormatFloat(v, 'f', 2, 64)
	if v > 0 && v < 0.01 {
		s = strings.TrimRight(strconv.FormatFloat(v, 'f', 6, 64), "0")
	}
	return sign(credits, s) + "£" + group(s)
}

// sign is "-" for a negative value that does not round to zero.
func sign(v float64, s string) string {
	if v < 0 && strings.Trim(s, "0.") != "" {
		return "-"
	}
	return ""
}

func group(s string) string {
	whole, frac, has := strings.Cut(s, ".")
	for i := len(whole) - 3; i > 0; i -= 3 {
		whole = whole[:i] + "," + whole[i:]
	}
	if has {
		return whole + "." + frac
	}
	return whole
}

// YesNo is a boolean in words.
func YesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
