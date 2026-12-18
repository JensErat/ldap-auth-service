//go:build integration

// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"errors"
	"os/exec"
	"strings"
	"testing"
)

// TestPlaintextLDAPPolicy checks configuration validation: plain ldap:// is
// refused unless LDAP_ALLOW_PLAINTEXT is set. It does not need a directory.
func TestPlaintextLDAPPolicy(t *testing.T) {
	requireServiceImage(t)

	t.Run("refused by default", func(t *testing.T) {
		code, output := runService(t, map[string]string{
			"LDAP_URL":     "ldap://ldap:389",
			"LDAP_BASE_DN": ldapBaseDN,
		}, "check-config")
		if code != 1 {
			t.Fatalf("exit code = %d, want 1; output:\n%s", code, output)
		}
		if !strings.Contains(output, "plaintext LDAP is disabled") {
			t.Fatalf("output does not explain the plaintext refusal:\n%s", output)
		}
	})

	t.Run("allowed with LDAP_ALLOW_PLAINTEXT", func(t *testing.T) {
		code, output := runService(t, map[string]string{
			"LDAP_URL":             "ldap://ldap:389",
			"LDAP_ALLOW_PLAINTEXT": "true",
			"LDAP_BASE_DN":         ldapBaseDN,
		}, "check-config")
		if code != 0 {
			t.Fatalf("exit code = %d, want 0; output:\n%s", code, output)
		}
	})
}

// runService runs the service image with the given environment and command.
func runService(t *testing.T, env map[string]string, command ...string) (int, string) {
	t.Helper()
	args := []string{"run", "--rm"}
	for key, value := range env {
		args = append(args, "-e", key+"="+value)
	}
	args = append(args, serviceImage)
	args = append(args, command...)
	return runDocker(t, args...)
}

func runDocker(t *testing.T, args ...string) (int, string) {
	t.Helper()
	cmd := exec.Command("docker", args...)
	output, err := cmd.CombinedOutput()
	if err == nil {
		return 0, string(output)
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), string(output)
	}
	t.Fatalf("running docker %s: %v", strings.Join(args, " "), err)
	return 0, ""
}
