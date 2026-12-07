package artifacttest

import "slices"

// pendingRecordClasses names the constructor vectors, cases and golden records
// of the record class contract (docs/artifact-store.md), which the Go stores do
// not implement yet (capsule-emit#644).
var pendingRecordClasses = []string{
	// constructor vectors
	"any_signer_without_keys", "any_signer_with_keys", "admit_both_classes", "admit_unknown_class",
	"admit_default_class", "max_record_bytes_ceiling", "max_record_bytes_above_ceiling", "max_record_bytes_zero",
	// cases
	"class_entry_roundtrip", "class_unsigned_roundtrip", "class_rejections", "class_not_admitted",
	"class_not_admitted_on_read", "class_admit_is_per_class", "class_conflict_across_classes", "any_signer",
	"size_limit_at", "size_limit_over", "size_limit_on_read", "size_limit_originals", "size_limit_originals_over", "size_limit_entry",
	"size_limit_entry_over", "class_index", "class_index_backfill",
	// checksum and line goldens
	"class.entry", "class.entry.json", "class.unsigned.stored", "class.unsigned.purged",
}

// PendingRecordClasses reports whether the named vector needs record classes,
// which this module does not implement yet, so runners skip it.
func PendingRecordClasses(name string) bool { return slices.Contains(pendingRecordClasses, name) }
