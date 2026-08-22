package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/term"
)

const version = "0.1.0"

const usage = `keep — store secrets outside your project, away from coding agents.

Usage:
  keep set <name>      store a secret (value from stdin, or a prompt)
  keep get <name>      print a secret (for the human, not agents)
  keep list            list secret names
  keep remove <name>   delete a secret
  keep help            show this help
  keep version         show version

Names may be given as stripe.secret_key or keep://stripe.secret_key.

In a project file, store only the reference:

  STRIPE_SECRET_KEY=keep://stripe.secret_key

The value itself is written to an age-encrypted vault under ~/.config/keep/
(or $KEEP_DIR). The vault and its identity must never be visible to a
sandboxed coding agent. See README.md for the security model.

Do not pass secret values as command-line arguments.
`

func main() {
	os.Exit(run(os.Args, os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) < 2 {
		fmt.Fprint(stderr, usage)
		return 2
	}

	cmd := args[1]
	switch cmd {
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	case "version", "-v", "--version":
		fmt.Fprintln(stdout, version)
		return 0
	}

	dir, err := vaultDir()
	if err != nil {
		fmt.Fprintf(stderr, "keep: %v\n", err)
		return 1
	}
	st, err := openStore(dir)
	if err != nil {
		fmt.Fprintf(stderr, "keep: %v\n", err)
		return 1
	}

	switch cmd {
	case "set":
		if len(args) != 3 {
			fmt.Fprintf(stderr, "keep: usage: keep set <name>\n")
			return 2
		}
		name, err := parseName(args[2])
		if err != nil {
			fmt.Fprintf(stderr, "keep: %v\n", err)
			return 2
		}
		value, err := readSecret(stdin, stderr)
		if err != nil {
			fmt.Fprintf(stderr, "keep: %v\n", err)
			return 1
		}
		created, err := st.set(name, value)
		if err != nil {
			fmt.Fprintf(stderr, "keep: %v\n", err)
			return 1
		}
		if created {
			fmt.Fprintf(stderr, "created age identity %s\n", st.identityPath())
		}
		fmt.Fprintf(stdout, "%s\n", secretRef(name))
		return 0

	case "get":
		if len(args) != 3 {
			fmt.Fprintf(stderr, "keep: usage: keep get <name>\n")
			return 2
		}
		name, err := parseName(args[2])
		if err != nil {
			fmt.Fprintf(stderr, "keep: %v\n", err)
			return 2
		}
		value, err := st.get(name)
		if err != nil {
			fmt.Fprintf(stderr, "keep: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, value)
		return 0

	case "list":
		if len(args) != 2 {
			fmt.Fprintf(stderr, "keep: usage: keep list\n")
			return 2
		}
		names, err := st.list()
		if err != nil {
			fmt.Fprintf(stderr, "keep: %v\n", err)
			return 1
		}
		for _, name := range names {
			fmt.Fprintln(stdout, name)
		}
		return 0

	case "remove":
		if len(args) != 3 {
			fmt.Fprintf(stderr, "keep: usage: keep remove <name>\n")
			return 2
		}
		name, err := parseName(args[2])
		if err != nil {
			fmt.Fprintf(stderr, "keep: %v\n", err)
			return 2
		}
		if err := st.remove(name); err != nil {
			fmt.Fprintf(stderr, "keep: %v\n", err)
			return 1
		}
		return 0

	default:
		fmt.Fprintf(stderr, "keep: unknown command %q\n\n%s", cmd, usage)
		return 2
	}
}

func vaultDir() (string, error) {
	if dir := strings.TrimSpace(os.Getenv("KEEP_DIR")); dir != "" {
		return filepath.Abs(dir)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "keep"), nil
	}
	return filepath.Join(home, ".config", "keep"), nil
}

func readSecret(stdin io.Reader, stderr io.Writer) (string, error) {
	if f, ok := stdin.(*os.File); ok {
		if term.IsTerminal(int(f.Fd())) {
			fmt.Fprint(stderr, "Secret: ")
			secret, err := term.ReadPassword(int(f.Fd()))
			fmt.Fprintln(stderr)
			if err != nil {
				return "", fmt.Errorf("read secret: %w", err)
			}
			value := string(secret)
			if value == "" {
				return "", fmt.Errorf("secret value is empty")
			}
			return value, nil
		}
	}
	data, err := io.ReadAll(stdin)
	if err != nil {
		return "", fmt.Errorf("read secret: %w", err)
	}
	value := strings.TrimRight(string(data), "\r\n")
	if value == "" {
		return "", fmt.Errorf("secret value is empty")
	}
	return value, nil
}
