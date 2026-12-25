// Command distroless-tool resolves Debian packages and makes the layers of an image
// without any other program.
package main

import (
	"context"
	"os"
	"os/signal"

	"github.com/perplexityai/rules_distroless/tools/distroless/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(cli.Main(ctx, os.Args[1:], os.Stdout, os.Stderr))
}
