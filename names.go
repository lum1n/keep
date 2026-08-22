package main

import (
	"fmt"
	"strings"
	"unicode"
)

const refScheme = "keep://"

const (
	minNameLen = 1
	maxNameLen = 128
)

// parseName accepts a vault secret name or a keep://name reference.
func parseName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", fmt.Errorf("secret name is required")
	}
	name = strings.TrimPrefix(name, refScheme)
	if err := validateName(name); err != nil {
		return "", err
	}
	return name, nil
}

func validateName(name string) error {
	if name == "" {
		return fmt.Errorf("secret name is required")
	}
	if len(name) > maxNameLen {
		return fmt.Errorf("secret name must be at most %d characters", maxNameLen)
	}
	for i, r := range name {
		if i == 0 {
			if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
				return fmt.Errorf("secret name %q must start with a letter or digit", name)
			}
			continue
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' || r == '_' || r == '-' {
			continue
		}
		return fmt.Errorf("secret name %q may only contain letters, digits, '.', '_' and '-'", name)
	}
	return nil
}

func secretRef(name string) string {
	return refScheme + name
}
