package main

import (
	"context"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	"github.com/Nulliance/nullbin-cli/internal/cli"
	"github.com/Nulliance/nullbin-cli/internal/procsec"
)

// version is overridden at release build time via -ldflags="-X main.version=vX.Y.Z".
var version = "dev"

func main() {
	procsec.Harden()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	app := cli.NewApp(resolveVersion())
	os.Exit(app.Run(ctx, os.Args[1:]))
}

// resolveVersion prefers the release ldflags value, then the module version
// Go embeds for `go install module@vX.Y.Z`, and finally "dev" for local builds.
func resolveVersion() string {
	if version != "dev" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		if v := bi.Main.Version; v != "" && v != "(devel)" {
			return v
		}
	}
	return version
}
