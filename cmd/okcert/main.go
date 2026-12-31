// Command okcert creates browser-accepted local CAs and HTTPS server
// certificates for macOS, installs/removes CA trust in macOS Keychain, and
// includes a lightweight HTTPS server/reverse-proxy for two-Mac setups.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
)

var commands = map[string]func(args []string) error{}

// version is set by release builds with -ldflags "-X main.version=...".
var version = "dev"

const rootUsage = `usage: okcert <command> [arguments]

Create a local CA, issue browser-accepted HTTPS certificates, and trust the CA
on one or more Macs.

commands:
  app       run the local (127.0.0.1) Web UI and HTTPS server manager
  ca        create, inspect, or export the local CA (init, info, export)
  issue     issue a browser-accepted HTTPS certificate for hostnames/IPs
  trust     install and trust a CA certificate in macOS Keychain
  untrust   remove a CA certificate from macOS Keychain
  verify    verify a certificate against a CA or the macOS trust store
  inspect   display details of a certificate PEM file
  serve     run an HTTPS test server or reverse proxy using a cert + key
  version   print version information

Run "okcert <command> --help" for command options.
`

func main() {
	os.Exit(runMain(os.Args[1:]))
}

func runMain(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, rootUsage)
		return 2
	}
	name := args[0]
	if slices.Contains([]string{"-h", "-help", "--help", "help"}, name) {
		fmt.Print(rootUsage)
		return 0
	}
	if name == "version" {
		fmt.Println("okcert", version)
		return 0
	}
	run, ok := commands[name]
	if !ok {
		fmt.Fprintf(os.Stderr, "okcert: unknown command %q\n\n%s", name, rootUsage)
		return 2
	}
	if err := run(args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "okcert %s: %v\n", name, err)
		return 1
	}
	return 0
}

func defaultCADir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".okcert"), nil
}

func resolveCADir(dir string) (string, error) {
	if dir != "" {
		return dir, nil
	}
	return defaultCADir()
}

func fileExists(path string) (bool, error) {
	_, err := os.Lstat(path)
	if err == nil {
		return true, nil
	}
	if os.IsNotExist(err) {
		return false, nil
	}
	return false, err
}
