package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"

	"github.com/okbrainhq/okcert/internal/app"
	"github.com/okbrainhq/okcert/web"
)

func init() { commands["app"] = runApp }

func runApp(args []string) error {
	f := flag.NewFlagSet("okcert app", flag.ContinueOnError)
	dev := f.Bool("dev", false, "development instance (port 4792, state in ~/.okcert-dev)")
	port := f.Int("port", 0, "local 127.0.0.1 `port` for the Web UI (default 4791, --dev 4792)")
	stateDir := f.String("state-dir", "", "`directory` for CA, certs, and settings (default ~/.okcert)")
	menu := f.Bool("menu", false, "communicate with the macOS menu bar app over stdin/stdout")
	launchExec := f.String("launch-exec", "", "executable path registered for macOS LaunchAgent auto-start")
	openBrowser := f.Bool("open", false, "open the Web UI in your default browser once ready")
	f.Usage = func() {
		fmt.Fprintf(os.Stderr, `usage: okcert app [flags]

Run the loopback-only (127.0.0.1) OkCert Web UI and HTTPS server manager.

flags:
`)
		f.PrintDefaults()
	}
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if f.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", f.Args())
	}

	if *port == 0 {
		*port = app.DefaultAppPort
		if *dev {
			*port = app.DefaultDevAppPort
		}
	}
	if *port < 1 || *port > 65535 {
		return fmt.Errorf("invalid port %d", *port)
	}

	dir := *stateDir
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		dir = filepath.Join(home, ".okcert")
		if *dev {
			dir += "-dev"
		}
	}

	opts := app.Options{
		Dir:        dir,
		Port:       *port,
		Version:    version,
		Dev:        *dev,
		Assets:     web.Files,
		LaunchExec: *launchExec,
	}
	if *menu {
		opts.MenuIn, opts.MenuOut = os.Stdin, os.Stdout
	}
	opts.Ready = func(url string) {
		if !*menu {
			fmt.Fprintf(os.Stderr, "OkCert Web UI ready at %s\n", url)
			if *openBrowser && runtime.GOOS == "darwin" {
				_ = exec.Command("/usr/bin/open", url).Start()
			}
		}
	}

	signal.Ignore(syscall.SIGPIPE)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()

	err := app.Run(ctx, opts)
	if err != nil && *menu {
		app.MenuError(os.Stdout, err)
	}
	return err
}
