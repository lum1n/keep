package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const canary = "PLAINTEXT_CANARY_sk_live_test_do_not_store_this_unencrypted_9f3c2a1b"

func TestVaultRoundTripAndNoPlaintext(t *testing.T) {
	st := testStore(t)

	if _, err := st.set("stripe.secret_key", canary); err != nil {
		t.Fatalf("set: %v", err)
	}

	got, err := st.get("stripe.secret_key")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got != canary {
		t.Fatalf("get = %q, want canary", got)
	}

	assertNoPlaintext(t, st, canary)
	assertAgeHeader(t, st)
	assertPrivateFiles(t, st)
}

func TestVaultCRUD(t *testing.T) {
	st := testStore(t)

	if _, err := st.set("openai.api_key", "sk-first"); err != nil {
		t.Fatalf("set: %v", err)
	}
	if _, err := st.set("stripe.secret_key", "sk-stripe"); err != nil {
		t.Fatalf("set: %v", err)
	}

	names, err := st.list()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if strings.Join(names, ",") != "openai.api_key,stripe.secret_key" {
		t.Fatalf("list = %v", names)
	}

	if _, err := st.set("openai.api_key", "sk-replaced"); err != nil {
		t.Fatalf("overwrite: %v", err)
	}
	got, err := st.get("openai.api_key")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got != "sk-replaced" {
		t.Fatalf("get after overwrite = %q", got)
	}

	if err := st.remove("openai.api_key"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if _, err := st.get("openai.api_key"); err == nil {
		t.Fatal("get after remove succeeded")
	}
	names, err = st.list()
	if err != nil {
		t.Fatalf("list after remove: %v", err)
	}
	if strings.Join(names, ",") != "stripe.secret_key" {
		t.Fatalf("list after remove = %v", names)
	}

	assertNoPlaintext(t, st, "sk-first", "sk-replaced", "sk-stripe")
}

func TestVaultMissingAndEmpty(t *testing.T) {
	st := testStore(t)

	names, err := st.list()
	if err != nil {
		t.Fatalf("list empty: %v", err)
	}
	if len(names) != 0 {
		t.Fatalf("list empty = %v", names)
	}
	if _, err := st.get("missing"); err == nil {
		t.Fatal("get on missing vault succeeded")
	}
	if err := st.remove("missing"); err == nil {
		t.Fatal("remove on missing vault succeeded")
	}
}

func TestProjectEnvNeverReceivesPlaintext(t *testing.T) {
	st := testStore(t)
	project := t.TempDir()
	envPath := filepath.Join(project, ".env")

	if _, err := st.set("stripe.secret_key", canary); err != nil {
		t.Fatalf("set: %v", err)
	}

	env := "STRIPE_SECRET_KEY=" + secretRef("stripe.secret_key") + "\n"
	if err := os.WriteFile(envPath, []byte(env), 0o644); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(body, []byte(canary)) {
		t.Fatal("project .env contains plaintext secret")
	}
	if !bytes.Contains(body, []byte("keep://stripe.secret_key")) {
		t.Fatal("project .env is missing keep:// reference")
	}
	assertNoPlaintext(t, st, canary)
}

func testStore(t *testing.T) *store {
	t.Helper()
	st, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func assertAgeHeader(t *testing.T, st *store) {
	t.Helper()
	data, err := os.ReadFile(st.vaultPath())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(data, []byte("age-encryption.org/v1")) {
		t.Fatalf("vault is not an age ciphertext: %q", data[:min(32, len(data))])
	}
}

func assertPrivateFiles(t *testing.T, st *store) {
	t.Helper()
	for _, path := range []string{st.identityPath(), st.vaultPath()} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != filePermissions {
			t.Fatalf("%s mode = %o, want %o", path, info.Mode().Perm(), filePermissions)
		}
	}
}

func assertNoPlaintext(t *testing.T, st *store, secrets ...string) {
	t.Helper()
	files := []string{st.vaultPath(), st.identityPath()}
	entries, err := os.ReadDir(st.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		files = append(files, filepath.Join(st.dir, entry.Name()))
	}
	seen := map[string]bool{}
	for _, path := range files {
		if seen[path] {
			continue
		}
		seen[path] = true
		data, err := os.ReadFile(path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			t.Fatal(err)
		}
		for _, secret := range secrets {
			if secret != "" && bytes.Contains(data, []byte(secret)) {
				t.Fatalf("plaintext secret %q found in %s", secret, path)
			}
		}
	}
}
