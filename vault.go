package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"

	"filippo.io/age"
)

const (
	vaultVersion    = 1
	identityFile    = "identity"
	vaultFile       = "vault.age"
	dirPermissions  = 0o700
	filePermissions = 0o600
)

// payload is the plaintext JSON stored inside vault.age.
type payload struct {
	Version int               `json:"version"`
	Secrets map[string]string `json:"secrets"`
}

type store struct {
	dir string
}

func openStore(dir string) (*store, error) {
	if dir == "" {
		return nil, fmt.Errorf("vault directory is empty")
	}
	return &store{dir: dir}, nil
}

func (s *store) identityPath() string { return filepath.Join(s.dir, identityFile) }
func (s *store) vaultPath() string    { return filepath.Join(s.dir, vaultFile) }

func (s *store) ensureDir() error {
	return os.MkdirAll(s.dir, dirPermissions)
}

func (s *store) loadIdentity() (*age.X25519Identity, bool, error) {
	data, err := os.ReadFile(s.identityPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("read identity: %w", err)
	}
	ids, err := age.ParseIdentities(bytes.NewReader(data))
	if err != nil {
		return nil, true, fmt.Errorf("parse identity: %w", err)
	}
	if len(ids) != 1 {
		return nil, true, fmt.Errorf("identity file must contain exactly one age identity")
	}
	id, ok := ids[0].(*age.X25519Identity)
	if !ok {
		return nil, true, fmt.Errorf("identity file is not an X25519 age identity")
	}
	return id, true, nil
}

func (s *store) createIdentity() (*age.X25519Identity, error) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		return nil, fmt.Errorf("generate age identity: %w", err)
	}
	if err := s.ensureDir(); err != nil {
		return nil, fmt.Errorf("create vault directory: %w", err)
	}
	body := "# keep age identity — this file is the decryption key. do not share it.\n" +
		"# public key: " + id.Recipient().String() + "\n" +
		id.String() + "\n"
	if err := writeFileAtomic(s.identityPath(), []byte(body), filePermissions); err != nil {
		return nil, fmt.Errorf("write identity: %w", err)
	}
	return id, nil
}

func (s *store) loadOrCreateIdentity() (*age.X25519Identity, bool, error) {
	id, found, err := s.loadIdentity()
	if err != nil {
		return nil, false, err
	}
	if found {
		return id, false, nil
	}
	id, err = s.createIdentity()
	if err != nil {
		return nil, false, err
	}
	return id, true, nil
}

func (s *store) decrypt(id *age.X25519Identity) (*payload, error) {
	data, err := os.ReadFile(s.vaultPath())
	if err != nil {
		if os.IsNotExist(err) {
			return &payload{Version: vaultVersion, Secrets: map[string]string{}}, nil
		}
		return nil, fmt.Errorf("read vault: %w", err)
	}
	r, err := age.Decrypt(bytes.NewReader(data), id)
	if err != nil {
		return nil, fmt.Errorf("decrypt vault: %w", err)
	}
	plain, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read decrypted vault: %w", err)
	}
	var p payload
	if err := json.Unmarshal(plain, &p); err != nil {
		return nil, fmt.Errorf("parse vault: %w", err)
	}
	if p.Version != vaultVersion {
		return nil, fmt.Errorf("unsupported vault version %d", p.Version)
	}
	if p.Secrets == nil {
		p.Secrets = map[string]string{}
	}
	return &p, nil
}

func (s *store) encrypt(id *age.X25519Identity, p *payload) error {
	if err := s.ensureDir(); err != nil {
		return fmt.Errorf("create vault directory: %w", err)
	}
	plain, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("encode vault: %w", err)
	}
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, id.Recipient())
	if err != nil {
		return fmt.Errorf("encrypt vault: %w", err)
	}
	if _, err := w.Write(plain); err != nil {
		return fmt.Errorf("encrypt vault: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("encrypt vault: %w", err)
	}
	if err := writeFileAtomic(s.vaultPath(), buf.Bytes(), filePermissions); err != nil {
		return fmt.Errorf("write vault: %w", err)
	}
	return nil
}

func (s *store) set(name, value string) (createdIdentity bool, err error) {
	id, createdIdentity, err := s.loadOrCreateIdentity()
	if err != nil {
		return false, err
	}
	p, err := s.decrypt(id)
	if err != nil {
		return createdIdentity, err
	}
	p.Secrets[name] = value
	return createdIdentity, s.encrypt(id, p)
}

func (s *store) get(name string) (string, error) {
	id, found, err := s.loadIdentity()
	if err != nil {
		return "", err
	}
	if !found {
		return "", fmt.Errorf("no vault found; store a secret with: keep set %s", name)
	}
	p, err := s.decrypt(id)
	if err != nil {
		return "", err
	}
	value, ok := p.Secrets[name]
	if !ok {
		return "", fmt.Errorf("secret %q not found", name)
	}
	return value, nil
}

func (s *store) list() ([]string, error) {
	id, found, err := s.loadIdentity()
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, nil
	}
	p, err := s.decrypt(id)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(p.Secrets))
	for name := range p.Secrets {
		names = append(names, name)
	}
	sort.Strings(names)
	return names, nil
}

func (s *store) remove(name string) error {
	id, found, err := s.loadIdentity()
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("no vault found")
	}
	p, err := s.decrypt(id)
	if err != nil {
		return err
	}
	if _, ok := p.Secrets[name]; !ok {
		return fmt.Errorf("secret %q not found", name)
	}
	delete(p.Secrets, name)
	return s.encrypt(id, p)
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".keep-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	ok = true
	return nil
}
