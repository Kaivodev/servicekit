package main

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func TestKubectlStderrTail(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"Unable to connect to the server: net/http: TLS handshake timeout", "Unable to connect to the server: net/http: TLS handshake timeout"},
		{`Error from server (Forbidden): pods "x" is forbidden: User "sa" cannot create resource "pods"`, "Error from server (Forbidden): pods … is forbidden: User … cannot create resource …"},
		{"dial tcp 192.168.0.1:443: i/o timeout", "dial tcp … i/o timeout"},
		{`The Secret "s" is invalid: data[key]: Invalid value: "c2VjcmV0"`, "The Secret … is invalid: data …"},
		{"auth eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoieCJ9.abcd1234 denied", "auth … denied"},
		{"token " + strings.Repeat("ab12", 16), "token …"},
		{"open postgresql://user:secret@host/db failed", "open … failed"},
		{"password=secret ignored words", "password …"},
		{"location=postgresql://user:secret@host/db hidden words", "location …"},
		{"invalid { harmless looking words", "invalid …"},
		{"invalid 'some key' `more words` ignored", "invalid … ignored"},
		{"before \"unfinished secret words", "before …"},
		{"before 'unfinished secret words", "before …"},
		{"before `unfinished secret words", "before …"},
		{`before "an escaped \" quote" after`, "before … after"},
		{"bad \xff \x00x dangerous\x1b[31m", "bad …"},
		{"first line\nlast nonempty line\n \t\r\n", "last nonempty line"},
		{"TLS1 HTTP22 i/ox2 /word … abcdefghijklmnopq", "TLS1 … i/ox2 …"},
		{"", ""},
		{strings.Repeat("prefix ", stderrLimit) + "\"private", "…"},
		{strings.Repeat("prefix ", stderrLimit) + "\nlast safe line", "last safe line"},
	} {
		var tail stderrTail
		for i := 0; i < len(tc.input); i += 37 {
			tail.Write([]byte(tc.input[i:min(i+37, len(tc.input))]))
		}
		if got := tail.lastLine(); got != tc.want {
			t.Errorf("got %q, want %q", got, tc.want)
		}
		if len(tail.data) > stderrLimit {
			t.Fatal("unbounded tail")
		}
	}
	var tail stderrTail
	tail.Write([]byte(strings.Repeat("fine $ ", stderrLimit) + "\n" + strings.Repeat("word $ ", 90)))
	if got := tail.lastLine(); !utf8.ValidString(got) || utf8.RuneCountInString(got) != 160 {
		t.Fatalf("bad output cap %q", got)
	}
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			for range 50 {
				tail.Write([]byte("safe\n"))
				_ = tail.lastLine()
			}
		})
	}
	wg.Wait()
}

func TestKubectlFailureReason(t *testing.T) {
	k := fakeKube(t)
	k.command = []string{"sh", "-c", `echo 'request "private value" denied' >&2; exit 7`}
	_, err := k.getData(t.Context(), "ns", "secret", "private-arg")
	if !errors.Is(err, errKubectlGet) || err.Error() != "kubectl get failed in ns: exit code 7: request … denied" {
		t.Fatal(err)
	}
	if got := failureText(func() { k.kubectl([]byte("private-input"), "ns", "apply", "private-arg") }); got != "kubectl apply failed in ns: exit code 7: request … denied" {
		t.Fatal(got)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err = k.invoke(ctx, nil); err == nil || err.Error() != "interrupted" {
		t.Fatal(err)
	}
	k.command = []string{"sleep", "2"}
	if _, err = k.invokeWithin(t.Context(), 20*time.Millisecond, nil); err == nil || err.Error() != "no answer within 20ms" {
		t.Fatal(err)
	}
	ctx, stop := context.WithTimeoutCause(t.Context(), 0, commandTimedOut)
	defer stop()
	if got := new(stderrTail).reason(ctx, 30*time.Second, err).Error(); got != "no answer within 30s" {
		t.Fatal(got)
	}
}
