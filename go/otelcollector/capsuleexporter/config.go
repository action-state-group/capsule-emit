// SPDX-License-Identifier: Apache-2.0

package capsuleexporter

import (
	"errors"
	"fmt"
	"strings"
)

// Config is the `capsule` exporter's configuration. The keys mirror the
// Python CapsuleOTelSpanExporter's parameters.
type Config struct {
	// Operator and Developer are the Capsule's operator and developer.
	Operator  string `mapstructure:"operator"`
	Developer string `mapstructure:"developer"`
	// SigningKeyFile is a PEM PKCS #8 Ed25519 private key
	// (`openssl genpkey -algorithm ed25519`).
	SigningKeyFile string `mapstructure:"signing_key_file"`
	// OutputPath is the file records are appended to, one JSON object per line.
	OutputPath string `mapstructure:"output_path"`
	// ClearTraceContext carries ids and the span name in clear; see BlockOptions.
	ClearTraceContext bool `mapstructure:"clear_trace_context"`
	// AdmitConditional names the clear-safe-conditional rows to carry.
	AdmitConditional []string `mapstructure:"admit_conditional"`
	// SemconvSource overrides DefaultSemconvSource.
	SemconvSource string `mapstructure:"semconv_source"`
}

// Validate refuses a config that would seal nothing useful or that names a
// conditional row the allow-list does not have (a typo would otherwise
// silently admit nothing).
func (c *Config) Validate() error {
	var errs []error
	for name, value := range map[string]string{
		"operator": c.Operator, "developer": c.Developer,
		"signing_key_file": c.SigningKeyFile, "output_path": c.OutputPath,
	} {
		if strings.TrimSpace(value) == "" {
			errs = append(errs, fmt.Errorf("%s is required", name))
		}
	}
	for _, key := range c.AdmitConditional {
		if SemconvAttributes[key] != ClearSafeConditional {
			errs = append(errs, fmt.Errorf("admit_conditional: %q is not a clear-safe-conditional row", key))
		}
	}
	return errors.Join(errs...)
}

func (c *Config) blockOptions() BlockOptions {
	admit := make(map[string]bool, len(c.AdmitConditional))
	for _, key := range c.AdmitConditional {
		admit[key] = true
	}
	return BlockOptions{ClearTraceContext: c.ClearTraceContext, AdmitConditional: admit, SemconvSource: c.SemconvSource}
}
