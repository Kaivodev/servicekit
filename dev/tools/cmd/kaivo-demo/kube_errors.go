package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
)

const stderrLimit = 4096

type stderrTail struct {
	mu      sync.Mutex
	data    []byte
	partial bool // The beginning of the oldest line was discarded.
}

func (t *stderrTail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := len(p)
	drop := len(t.data) + n - stderrLimit
	if drop > 0 {
		if drop > len(t.data) {
			skip := drop - len(t.data)
			t.partial = p[skip-1] != '\n'
			p = p[skip:]
			t.data = t.data[:0]
		} else {
			t.partial = t.data[drop-1] != '\n'
			t.data = t.data[:copy(t.data, t.data[drop:])]
		}
	}
	t.data = append(t.data, p...)
	return n, nil
}

var (
	commandTimedOut = errors.New("command deadline reached")
	quotedText      = regexp.MustCompile(`"(?:\\.|[^"\\])*(?:"|\\?$)|'(?:\\.|[^'\\])*(?:'|\\?$)|\x60(?:\\.|[^\x60\\])*(?:\x60|\\?$)`)
	harmlessWord    = regexp.MustCompile(`^[A-Za-z]{1,16}(/[A-Za-z]{1,16})?[0-9]?$`)
)

func (t *stderrTail) lastLine() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	data := bytes.TrimRightFunc(t.data, unicode.IsSpace)
	if i := bytes.LastIndexByte(data, '\n'); i >= 0 {
		data = data[i+1:]
	} else if t.partial {
		// Its opening quote, URL or manifest delimiter may be outside the tail.
		return "…"
	}
	line := quotedText.ReplaceAllString(string(data), " … ")
	if i := strings.IndexAny(line, "{[="); i >= 0 {
		line = line[:i] + " …"
	}
	var words []string
	for _, word := range strings.Fields(line) {
		if !harmlessWord.MatchString(strings.Trim(word, "():,;.")) {
			if len(words) > 0 && words[len(words)-1] == "…" {
				continue
			}
			word = "…"
		}
		words = append(words, word)
	}
	line = strings.Join(words, " ")
	if r := []rune(line); len(r) > 160 {
		return string(r[:159]) + "…"
	}
	return line
}

func (t *stderrTail) reason(ctx context.Context, limit time.Duration, err error) error {
	var exit *exec.ExitError
	var reason string
	switch {
	case errors.Is(context.Cause(ctx), commandTimedOut):
		reason = "no answer within " + limit.String()
	case ctx.Err() != nil:
		reason = "interrupted"
	case err == nil:
		reason = "exit code 0"
	case errors.As(err, &exit):
		if exit.ExitCode() < 0 {
			reason = "interrupted"
		} else {
			reason = fmt.Sprintf("exit code %d", exit.ExitCode())
		}
	default:
		reason = "could not start command"
	}
	if line := t.lastLine(); line != "" {
		reason += ": " + line
	}
	return errors.New(reason)
}
