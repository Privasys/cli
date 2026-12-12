// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package auth

import (
	"context"
	"strings"
	"testing"

	"github.com/Privasys/cli/internal/config"
)

func TestAppAudienceIsDashlessLowercaseHex(t *testing.T) {
	got, err := AppAudience("E2EC1AE1-2294-41CF-A8ED-4E6AD051AB73")
	if err != nil || got != "app:e2ec1ae1229441cfa8ed4e6ad051ab73" {
		t.Fatalf("got %q, %v", got, err)
	}
	for _, bad := range []string{"", "cai-imperial", "e2ec1ae1", "zz" + strings.Repeat("0", 30)} {
		if _, err := AppAudience(bad); err == nil {
			t.Errorf("%q was taken as an app id", bad)
		}
	}
}

// A token for the app passes; a platform token, or one for another app, never.
func TestOnlyATokenForTheAppIsPresented(t *testing.T) {
	want := "app:e2ec1ae1229441cfa8ed4e6ad051ab73"
	if err := checkAppToken(tokenWith(`{"aud":"`+want+`"}`), want); err != nil {
		t.Fatalf("the app's token was refused: %v", err)
	}
	if err := checkAppToken(tokenWith(`{"aud":["`+want+`","x"]}`), want); err != nil {
		t.Fatalf("a list with the app's audience was refused: %v", err)
	}
	for _, claims := range []string{
		`{"aud":"` + config.DefaultAudience + `"}`,
		`{"aud":["` + want + `","` + config.DefaultAudience + `"]}`,
		`{"aud":"` + config.TestAudience + `"}`,
		`{"aud":"app:00000000000000000000000000000000"}`,
		`{}`,
	} {
		if err := checkAppToken(tokenWith(claims), want); err == nil {
			t.Errorf("%s was presented to the app", claims)
		}
	}
}

// PRIVASYS_ACCESS_TOKEN holding a platform token never reaches the app.
func TestAnEnvironmentPlatformTokenIsNotSentToTheApp(t *testing.T) {
	t.Setenv("PRIVASYS_ACCESS_TOKEN", tokenWith(`{"aud":"`+config.DefaultAudience+`"}`))
	if _, err := AppCredential(context.Background(), "https://issuer.invalid", "e2ec1ae1229441cfa8ed4e6ad051ab73", AppCredToken); err == nil {
		t.Fatal("a platform token was returned for the app")
	}
}

func TestTheAPIKeyComesFromTheEnvironmentOnly(t *testing.T) {
	t.Setenv(EnvAppAPIKey, "")
	if _, err := AppCredential(context.Background(), "", "x", AppCredAPIKey); err == nil {
		t.Fatal("an empty key was accepted")
	}
	t.Setenv(EnvAppAPIKey, " k-123 ")
	if k, err := AppCredential(context.Background(), "", "x", AppCredAPIKey); err != nil || k != "k-123" {
		t.Fatalf("got %q, %v", k, err)
	}
	if _, err := AppCredential(context.Background(), "", "x", "platform"); err == nil {
		t.Fatal("an unknown mode was accepted")
	}
}
