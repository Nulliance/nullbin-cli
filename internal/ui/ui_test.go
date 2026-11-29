package ui

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestPlainStyleEmitsNoEscapes(t *testing.T) {
	var s Style
	for _, out := range []string{s.Bold("x"), s.Red("x"), s.Cyan("x"), s.progressLine("Up", 5, 10)} {
		if strings.Contains(out, "\x1b") {
			t.Fatalf("plain style emitted escape: %q", out)
		}
	}
	if s.Check() != "ok" || s.Warn() != "warning:" || s.Info() != "notice:" {
		t.Fatal("plain glyphs changed")
	}
}

func TestSupportedNonTTY(t *testing.T) {
	if Supported(nil, nil) {
		t.Fatal("nil file must not be supported")
	}
}

func TestDisabledSpinnerIsSilent(t *testing.T) {
	var buf bytes.Buffer
	sp := NewSpinner(&buf, Style{})
	sp.Start("working")
	sp.Progress("Uploading", 1, 2)
	sp.Pause()
	sp.Success("done")
	sp.Stop()
	if buf.Len() != 0 {
		t.Fatalf("disabled spinner wrote %q", buf.String())
	}
}

func TestEnabledSpinnerLifecycle(t *testing.T) {
	var buf bytes.Buffer
	sp := NewSpinner(&buf, Style{enabled: true})
	sp.Start("working")
	sp.Progress("Uploading", 50, 100)
	sp.Pause()
	sp.Start("again")
	sp.Success("done")
	sp.Stop() // idempotent
	out := buf.String()
	if !strings.Contains(out, "done\n") || !strings.HasSuffix(out, "done\n") {
		t.Fatalf("unexpected spinner output tail: %q", out)
	}
	if strings.Count(out, showCur) < 2 {
		t.Fatalf("cursor not restored after each pause: %q", out)
	}
}

func TestProgressLine(t *testing.T) {
	var s Style
	got := s.progressLine("Up", 512, 1024)
	if !strings.Contains(got, " 50%") || !strings.Contains(got, "512 B / 1.0 KiB") {
		t.Fatalf("progressLine = %q", got)
	}
	if got := s.progressLine("Up", 5, 0); got != "Up 5 B" {
		t.Fatalf("unknown-total progressLine = %q", got)
	}
}

func TestHumanBytes(t *testing.T) {
	cases := map[int64]string{0: "0 B", 1023: "1023 B", 1024: "1.0 KiB", 5 << 20: "5.0 MiB", 3 << 30: "3.0 GiB"}
	for in, want := range cases {
		if got := HumanBytes(in); got != want {
			t.Errorf("HumanBytes(%d) = %q, want %q", in, got, want)
		}
	}
}

func TestCountingReader(t *testing.T) {
	var last int64
	r := &CountingReader{R: strings.NewReader("hello world"), Fn: func(n int64) { last = n }}
	b, err := io.ReadAll(r)
	if err != nil || string(b) != "hello world" || last != 11 {
		t.Fatalf("got %q, last=%d, err=%v", b, last, err)
	}
}
