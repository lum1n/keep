package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestCLISetGetListRemove(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("KEEP_DIR", dir)

	stdout, stderr, code := runKeep(t, "set", "stripe.secret_key", canary)
	if code != 0 {
		t.Fatalf("set exit %d: %s", code, stderr)
	}
	if stdout != "keep://stripe.secret_key\n" {
		t.Fatalf("set stdout = %q", stdout)
	}
	if !strings.Contains(stderr, "created age identity") {
		t.Fatalf("set should report identity creation, stderr=%q", stderr)
	}

	stdout, stderr, code = runKeep(t, "get", "stripe.secret_key", "")
	if code != 0 {
		t.Fatalf("get exit %d: %s", code, stderr)
	}
	if stdout != canary+"\n" {
		t.Fatalf("get stdout = %q", stdout)
	}

	stdout, stderr, code = runKeep(t, "get", "keep://stripe.secret_key", "")
	if code != 0 {
		t.Fatalf("get via ref exit %d: %s", code, stderr)
	}
	if stdout != canary+"\n" {
		t.Fatalf("get via ref stdout = %q", stdout)
	}

	stdout, stderr, code = runKeep(t, "list", "", "")
	if code != 0 {
		t.Fatalf("list exit %d: %s", code, stderr)
	}
	if stdout != "stripe.secret_key\n" {
		t.Fatalf("list stdout = %q", stdout)
	}

	st, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	assertNoPlaintext(t, st, canary)
	assertAgeHeader(t, st)

	_, stderr, code = runKeep(t, "remove", "stripe.secret_key", "")
	if code != 0 {
		t.Fatalf("remove exit %d: %s", code, stderr)
	}
	_, stderr, code = runKeep(t, "get", "stripe.secret_key", "")
	if code != 1 {
		t.Fatalf("get after remove exit %d, want 1; stderr=%s", code, stderr)
	}
}

func TestCLIRejectsEmptyAndUnknown(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("KEEP_DIR", dir)

	_, stderr, code := runKeep(t, "set", "ok", "")
	if code != 1 || !strings.Contains(stderr, "empty") {
		t.Fatalf("empty set: code=%d stderr=%q", code, stderr)
	}

	_, stderr, code = runKeep(t, "set", "../nope", "value")
	if code != 2 {
		t.Fatalf("bad name: code=%d stderr=%q", code, stderr)
	}

	_, stderr, code = runKeep(t, "explode", "", "")
	if code != 2 || !strings.Contains(stderr, "unknown command") {
		t.Fatalf("unknown: code=%d stderr=%q", code, stderr)
	}

	_, stderr, code = runKeep(t, "get", "missing", "")
	if code != 1 {
		t.Fatalf("missing get: code=%d stderr=%q", code, stderr)
	}
}

func TestCLIHelpAndVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"keep", "help"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 || !strings.Contains(stdout.String(), "keep set") {
		t.Fatalf("help: code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = run([]string{"keep", "version"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 || strings.TrimSpace(stdout.String()) != version {
		t.Fatalf("version: code=%d out=%q", code, stdout.String())
	}
}

func runKeep(t *testing.T, cmd, name, secret string) (stdout, stderr string, code int) {
	t.Helper()
	args := []string{"keep", cmd}
	if name != "" {
		args = append(args, name)
	}
	var out, errb bytes.Buffer
	code = run(args, strings.NewReader(secret), &out, &errb)
	return out.String(), errb.String(), code
}
