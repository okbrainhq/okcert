//go:build !darwin

package trust

import (
	"crypto/x509"
	"fmt"
	"io"
)

func installOS(_ Runner, caCertPath string, _ Scope, _ io.Writer) error {
	return fmt.Errorf("automatic trust installation is only supported on macOS; manually trust %s in your OS/browser store", caCertPath)
}

func installGUIOs(r Runner, caCertPath string, scope Scope) error {
	return installOS(r, caCertPath, scope, nil)
}

func removeOS(_ Runner, caCertPath string, _ *x509.Certificate, _ Scope, _ io.Writer) error {
	return fmt.Errorf("automatic trust removal is only supported on macOS; manually remove %s from your OS/browser store", caCertPath)
}

func removeGUIOs(r Runner, caCertPath string, caCert *x509.Certificate, scope Scope) error {
	return removeOS(r, caCertPath, caCert, scope, nil)
}

func installCommandOS(_ Runner, _ string, _ Scope) string {
	return ""
}

func removeCommandOS(_ Runner, _ string, _ *x509.Certificate, _ Scope) string {
	return ""
}

func isTrustedOS(_ Runner, _ string) (bool, error) {
	return false, nil
}

func verifyCertOS(_ Runner, _, _, _ string) (VerifyResult, error) {
	return VerifyResult{OK: false, Engine: "unsupported"}, nil
}
