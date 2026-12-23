package sshclient

import (
	"errors"
	"strings"
	"testing"
)

func TestHostKeyAlgorithmPassesStartWithClientDefaultAndCoverEveryType(t *testing.T) {
	passes := hostKeyAlgorithmPasses()
	if len(passes) < 4 {
		t.Fatalf("algorithm passes = %d, want at least 4", len(passes))
	}
	if passes[0] != nil {
		t.Fatalf("first pass = %v, want the client default (nil)", passes[0])
	}
	joined := ""
	for _, pass := range passes[1:] {
		joined += " " + strings.Join(pass, " ")
	}
	for _, want := range []string{"ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("algorithm passes miss %s, got %q", want, joined)
		}
	}
}

func TestHostKeyMismatchErrorStaysClassifiableAsFingerprintMismatch(t *testing.T) {
	err := error(&hostKeyMismatchError{hostname: "192.0.2.7:22", expected: "SHA256:aaa", actual: "SHA256:bbb"})
	if !strings.Contains(strings.ToLower(err.Error()), "fingerprint mismatch") {
		t.Fatalf("error text %q must keep the fingerprint mismatch wording", err.Error())
	}
	var mismatch *hostKeyMismatchError
	if !errors.As(err, &mismatch) || mismatch.actual != "SHA256:bbb" {
		t.Fatalf("errors.As must recover the offered fingerprint, got %#v", mismatch)
	}
}