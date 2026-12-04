package emit

import (
	"encoding/json"
	"fmt"
	"regexp"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
)

var extensionNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// baseMembers are the top-level member names the base profile defines,
// including the ones this library never writes and the local-only envelope
// fields that capsule_id derivation strips. An Extension may not use them.
var baseMembers = map[string]bool{
	"spec_version": true, "format_version": true, "canonicalization_id": true,
	"capsule_id": true, "action_id": true, "action_type": true, "operator": true,
	"developer": true, "timestamp": true, "epoch_id": true, "domain": true,
	"provenance": true, "provenance_mode": true, "disposition": true,
	"effect": true, "chain": true, "assurance": true, "cross_party": true,
	"model_attestation": true, "references": true, "constraints": true,
	"compliance": true, "signature": true, "key_id": true,
}

// computeMemberNamePattern admits dotted names such as
// `org.agentactioncapsule.otel` and `ext.otel.span_time`.
var computeMemberNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$`)

// baseComputeMembers are the compute_attestation members this library writes
// itself. A ComputeAttestation member may not use them.
var baseComputeMembers = map[string]bool{
	"agent_input_digest": true, "agent_output_digest": true, "runtime": true,
	"carried_artifact": true, "carried_input_digest": true, "composed_members": true,
}

// computeMemberValue validates one ComputeAttestation member against the
// compute_attestation built so far and returns its decoded value.
func computeMemberValue(member Extension, compute map[string]any) (any, error) {
	if !computeMemberNamePattern.MatchString(member.Name) {
		return nil, fmt.Errorf("compute member name %q must be dot-separated lowercase segments of letters, digits and underscores", member.Name)
	}
	if baseComputeMembers[member.Name] {
		return nil, fmt.Errorf("compute member %q is a base compute_attestation member", member.Name)
	}
	if _, exists := compute[member.Name]; exists {
		return nil, fmt.Errorf("compute member %q is given more than once", member.Name)
	}
	return memberValue("compute member", member, "$.model_attestation.compute_attestation."+member.Name)
}

// extensionValue validates one Extension against the payload built so far and
// returns its decoded value.
func extensionValue(extension Extension, payload map[string]any) (any, error) {
	if !extensionNamePattern.MatchString(extension.Name) {
		return nil, fmt.Errorf("extension name %q must be lowercase letters, digits and underscores, starting with a letter", extension.Name)
	}
	if baseMembers[extension.Name] {
		return nil, fmt.Errorf("extension %q is a base-profile member", extension.Name)
	}
	if _, exists := payload[extension.Name]; exists {
		return nil, fmt.Errorf("extension %q is given more than once", extension.Name)
	}
	return memberValue("extension", extension, "$."+extension.Name)
}

// memberValue decodes and checks one named JSON value: present, not null,
// float-free and within the interoperable integer range.
func memberValue(kind string, member Extension, path string) (any, error) {
	if len(member.Value) == 0 {
		return nil, fmt.Errorf("%s %q has no value", kind, member.Name)
	}
	value, err := decodeStrictJSON(member.Value)
	if err != nil {
		return nil, fmt.Errorf("%s %q: %w", kind, member.Name, err)
	}
	if value == nil {
		return nil, fmt.Errorf("%s %q must not be null", kind, member.Name)
	}
	if err := checkExtensionNumbers(value, path); err != nil {
		return nil, err
	}
	return value, nil
}

// checkExtensionNumbers refuses a float or an integer outside the
// interoperable range anywhere in an extension value (base profile §5.1).
func checkExtensionNumbers(value any, path string) error {
	switch typed := value.(type) {
	case json.Number:
		if canonical.IsFloat(typed) {
			return fmt.Errorf("float at %s: floating-point values are forbidden in a Capsule", path)
		}
		if canonical.IsUnsafeInt(typed) {
			return fmt.Errorf("integer at %s is outside the interoperable range", path)
		}
	case map[string]any:
		for key, item := range typed {
			if err := checkExtensionNumbers(item, path+"."+key); err != nil {
				return err
			}
		}
	case []any:
		for index, item := range typed {
			if err := checkExtensionNumbers(item, fmt.Sprintf("%s[%d]", path, index)); err != nil {
				return err
			}
		}
	}
	return nil
}
