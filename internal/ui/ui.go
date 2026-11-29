// Package ui provides small, dependency-free terminal niceties for
// nullbin-cli: ANSI styling, an animated spinner, and a byte progress bar.
//
// Everything degrades to plain text when the target stream is not an
// interactive terminal, when NO_COLOR is set, or when TERM=dumb, so piped
// output, scripts, and --json consumers never see escape sequences.
package ui

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/term"
)

const (
	reset     = "\x1b[0m"
	bold      = "\x1b[1m"
	dim       = "\x1b[2m"
	red       = "\x1b[31m"
	green     = "\x1b[32m"
	yellow    = "\x1b[33m"
	magenta   = "\x1b[35m"
	cyan      = "\x1b[36m"
	clearLine = "\r\x1b[2K"
	hideCur   = "\x1b[?25l"
	showCur   = "\x1b[?25h"
)

// Style decorates text with ANSI sequences when enabled.
type Style struct {
	enabled bool
}

// NewStyle reports a Style enabled only when f is an interactive terminal and
// the environment does not opt out (NO_COLOR, TERM=dumb).
func NewStyle(f *os.File, getenv func(string) string) Style {
	return Style{enabled: Supported(f, getenv)}
}

// Supported reports whether ANSI styling and animation should be used on f.
func Supported(f *os.File, getenv func(string) string) bool {
	if f == nil || !term.IsTerminal(int(f.Fd())) {
		return false
	}
	if getenv == nil {
		getenv = os.Getenv
	}
	if getenv("NO_COLOR") != "" || getenv("TERM") == "dumb" {
		return false
	}
	return enableVT(f)
}

// Enabled reports whether this style emits escape sequences.
func (s Style) Enabled() bool { return s.enabled }

func (s Style) wrap(code, text string) string {
	if !s.enabled || text == "" {
		return text
	}
	return code + text + reset
}

func (s Style) Bold(t string) string    { return s.wrap(bold, t) }
func (s Style) Dim(t string) string     { return s.wrap(dim, t) }
func (s Style) Red(t string) string     { return s.wrap(bold+red, t) }
func (s Style) Green(t string) string   { return s.wrap(green, t) }
func (s Style) Yellow(t string) string  { return s.wrap(yellow, t) }
func (s Style) Cyan(t string) string    { return s.wrap(cyan, t) }
func (s Style) Magenta(t string) string { return s.wrap(magenta, t) }

// Check returns a success glyph ("✓" styled, or "ok" plain).
func (s Style) Check() string {
	if !s.enabled {
		return "ok"
	}
	return s.wrap(bold+green, "✓")
}

// Warn returns a warning glyph.
func (s Style) Warn() string {
	if !s.enabled {
		return "warning:"
	}
	return s.wrap(bold+yellow, "!")
}

// Info returns an informational glyph.
func (s Style) Info() string {
	if !s.enabled {
		return "notice:"
	}
	return s.wrap(bold+cyan, "i")
}

var spinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

// Spinner animates a status line on an interactive terminal. On a
// non-terminal it is a silent no-op so callers never need to branch.
type Spinner struct {
	w     io.Writer
	style Style

	mu      sync.Mutex
	msg     string
	running bool
	stop    chan struct{}
	done    chan struct{}
	started time.Time
}

// NewSpinner creates a spinner that writes to w using style; it animates only
// when style is enabled.
func NewSpinner(w io.Writer, style Style) *Spinner {
	return &Spinner{w: w, style: style}
}

// Start begins (or resumes) animating with msg.
func (sp *Spinner) Start(msg string) {
	if sp == nil || !sp.style.enabled {
		return
	}
	sp.mu.Lock()
	sp.msg = msg
	if sp.running {
		sp.mu.Unlock()
		return
	}
	sp.running = true
	if sp.started.IsZero() {
		sp.started = time.Now()
	}
	sp.stop = make(chan struct{})
	sp.done = make(chan struct{})
	stop, done := sp.stop, sp.done
	_, _ = io.WriteString(sp.w, hideCur)
	sp.mu.Unlock()

	go sp.loop(stop, done)
}

func (sp *Spinner) loop(stop, done chan struct{}) {
	defer close(done)
	t := time.NewTicker(80 * time.Millisecond)
	defer t.Stop()
	i := 0
	for {
		sp.mu.Lock()
		frame := sp.style.Magenta(spinnerFrames[i%len(spinnerFrames)])
		elapsed := time.Since(sp.started)
		line := clearLine + frame + " " + sp.msg
		if elapsed >= 2*time.Second {
			line += " " + sp.style.Dim(fmt.Sprintf("%.0fs", elapsed.Seconds()))
		}
		_, _ = io.WriteString(sp.w, line)
		sp.mu.Unlock()
		i++
		select {
		case <-stop:
			return
		case <-t.C:
		}
	}
}

// Update changes the status message while running.
func (sp *Spinner) Update(msg string) {
	if sp == nil || !sp.style.enabled {
		return
	}
	sp.mu.Lock()
	sp.msg = msg
	sp.mu.Unlock()
}

// Progress renders a byte progress bar as the status message.
func (sp *Spinner) Progress(label string, done, total int64) {
	if sp == nil || !sp.style.enabled {
		return
	}
	sp.Update(sp.style.progressLine(label, done, total))
}

func (s Style) progressLine(label string, done, total int64) string {
	const width = 24
	if total <= 0 {
		return label + " " + s.Dim(HumanBytes(done))
	}
	if done > total {
		done = total
	}
	frac := float64(done) / float64(total)
	filled := int(frac * width)
	bar := s.Cyan(strings.Repeat("█", filled)) + s.Dim(strings.Repeat("░", width-filled))
	return fmt.Sprintf("%s %s %3.0f%% %s", label, bar, frac*100,
		s.Dim(HumanBytes(done)+" / "+HumanBytes(total)))
}

// Pause stops animating and clears the line (e.g. before an interactive
// prompt). Start resumes it.
func (sp *Spinner) Pause() {
	if sp == nil || !sp.style.enabled {
		return
	}
	sp.mu.Lock()
	if !sp.running {
		sp.mu.Unlock()
		return
	}
	sp.running = false
	stop, done := sp.stop, sp.done
	sp.mu.Unlock()

	close(stop)
	<-done
	_, _ = io.WriteString(sp.w, clearLine+showCur)
}

// Stop halts the spinner and clears its line.
func (sp *Spinner) Stop() { sp.Pause() }

// Success stops the spinner and leaves a "✓ msg" line behind.
func (sp *Spinner) Success(msg string) {
	if sp == nil || !sp.style.enabled {
		return
	}
	sp.Pause()
	_, _ = fmt.Fprintf(sp.w, "%s %s\n", sp.style.Check(), msg)
}

// HumanBytes formats n using binary units.
func HumanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// CountingReader reports cumulative bytes read through fn.
type CountingReader struct {
	R  io.Reader
	Fn func(n int64)
	n  int64
}

func (c *CountingReader) Read(p []byte) (int, error) {
	n, err := c.R.Read(p)
	if n > 0 {
		c.n += int64(n)
		if c.Fn != nil {
			c.Fn(c.n)
		}
	}
	return n, err
}
