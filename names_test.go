package main

import "testing"

func TestParseName(t *testing.T) {
	t.Parallel()

	ok := []struct {
		in, want string
	}{
		{"stripe.secret_key", "stripe.secret_key"},
		{"keep://stripe.secret_key", "stripe.secret_key"},
		{"  openai.api_key  ", "openai.api_key"},
		{"keep://openai.api_key", "openai.api_key"},
		{"GH-TOKEN", "GH-TOKEN"},
		{"a", "a"},
		{"x_1", "x_1"},
	}
	for _, tc := range ok {
		got, err := parseName(tc.in)
		if err != nil {
			t.Fatalf("parseName(%q): %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("parseName(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if secretRef(got) != refScheme+tc.want {
			t.Fatalf("secretRef(%q) = %q", got, secretRef(got))
		}
	}

	bad := []string{
		"",
		"   ",
		"keep://",
		"../etc/passwd",
		"foo/bar",
		"has space",
		"bad:name",
		".hidden",
		"-leading",
		"_leading",
	}
	for _, in := range bad {
		if _, err := parseName(in); err == nil {
			t.Fatalf("parseName(%q) succeeded, want error", in)
		}
	}
}
