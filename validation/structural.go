package validation

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"

	"github.com/CycloSec001/schema-go/v2/profiles"
	"github.com/CycloSec001/schema-go/v2/rules"
	"github.com/CycloSec001/schema-go/v2/schema"
)

func eventDocument(event schema.UnifiedEventV2) map[string]any {
	data, _ := json.Marshal(event)
	var document map[string]any
	_ = json.Unmarshal(data, &document)
	return document
}

func validateRequired(document map[string]any, descriptor profiles.Descriptor) []issue {
	var issues []issue
	for _, path := range descriptor.RequiredPaths {
		value, exists := lookupPath(document, path)
		if !exists || isMissingValue(value) {
			issues = append(issues, problem(CodeRequiredMissing, schema.ValidationLayerSchema, path, "required field is absent", "profile.required"))
		}
	}
	return issues
}

func validateForbidden(document map[string]any, descriptor profiles.Descriptor, authorized map[string]struct{}) []issue {
	var issues []issue
	for _, path := range descriptor.ForbiddenPaths {
		if pathAuthorized(path, authorized) {
			continue
		}
		if value, exists := lookupPath(document, path); exists && !isEmptyValue(value) {
			issues = append(issues, problem(CodeOwnerViolation, schema.ValidationLayerSecurity, path, "field is not authorized for this validation profile", "profile.forbidden"))
		}
	}
	for _, prefix := range descriptor.ForbiddenPrefixes {
		if pathAuthorized(prefix, authorized) {
			continue
		}
		if value, exists := lookupPath(document, prefix); exists && !isEmptyValue(value) {
			issues = append(issues, problem(CodeOwnerViolation, schema.ValidationLayerSecurity, prefix, "field group is not authorized for this validation profile", "profile.forbidden_prefix"))
		}
	}
	return issues
}

func validateCollections(event schema.UnifiedEventV2, config rules.Manifest) []issue {
	var issues []issue
	const maxEventArrayItems = 10000
	arrays := []struct {
		path string
		len  int
	}{
		{"pipeline.processing", len(event.Pipeline.Processing)}, {"pipeline.dropped_fields", len(event.Pipeline.DroppedFields)},
		{"pipeline.parent_event_ids", len(event.Pipeline.ParentEventIDs)}, {"event.file.hashes", fileHashCount(event)},
		{"enrichment.geo", len(event.Enrichment.Geo)}, {"enrichment.runs", len(event.Enrichment.Runs)},
	}
	for _, array := range arrays {
		if array.len > maxEventArrayItems {
			issues = append(issues, problem(CodeArrayLimitExceeded, schema.ValidationLayerSchema, array.path, "array exceeds the generated item limit", "array.limit"))
		}
	}
	if event.Transport.Agent != nil {
		if len(event.Transport.Agent.Labels) > config.Limits.AgentLabels {
			issues = append(issues, problem(CodeArrayLimitExceeded, schema.ValidationLayerSchema, "transport.agent.labels", "agent labels exceed the entry limit", "labels.limit"))
		}
		for key, value := range event.Transport.Agent.Labels {
			if len([]byte(key)) > config.Limits.LabelKeyBytes || len([]byte(value)) > config.Limits.LabelValueBytes {
				issues = append(issues, problem(CodeRangeInvalid, schema.ValidationLayerBusiness, "transport.agent.labels", "agent label exceeds the UTF-8 byte limit", "labels.size"))
				break
			}
		}
	}
	seenWarnings := map[schema.IssueCode]struct{}{}
	for index, code := range event.Validation.Warnings {
		if _, exists := seenWarnings[code]; exists {
			issues = append(issues, problem(CodeArrayDuplicate, schema.ValidationLayerBusiness, fmt.Sprintf("validation.warnings[%d]", index), "warning codes must be unique", "array.unique_warning"))
		}
		seenWarnings[code] = struct{}{}
	}
	seenRuns := map[schema.UUID]struct{}{}
	for index, run := range event.Enrichment.Runs {
		if _, exists := seenRuns[run.ID]; exists {
			issues = append(issues, problem(CodeArrayDuplicate, schema.ValidationLayerBusiness, fmt.Sprintf("enrichment.runs[%d].id", index), "enrichment run IDs must be unique", "array.unique_run"))
		}
		seenRuns[run.ID] = struct{}{}
	}
	return issues
}

func validateExtensions(event schema.UnifiedEventV2, config rules.Manifest) []issue {
	var issues []issue
	if len(event.Event.Extensions) > config.Extensions.MaxNamespaces {
		issues = append(issues, problem(CodeExtensionQuotaExceeded, schema.ValidationLayerSchema, "event.extensions", "extension namespace count exceeds quota", "extensions.count"))
	}
	total := 0
	keys := make([]string, 0, len(event.Event.Extensions))
	for key := range event.Event.Extensions {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		value := event.Event.Extensions[key]
		total += len(key) + len(value)
		if !strings.HasPrefix(key, config.Extensions.RequiredNamespacePrefix) {
			issues = append(issues, problem(CodeExtensionForbidden, schema.ValidationLayerSecurity, "event.extensions."+key, "extension namespace is not registered", "extensions.namespace"))
		}
		if !json.Valid(value) {
			issues = append(issues, problem(CodeUnknownField, schema.ValidationLayerSchema, "event.extensions."+key, "extension value is not valid typed JSON", "extensions.typed_value"))
		}
	}
	if total > config.Extensions.MaxTotalBytes {
		issues = append(issues, problem(CodeExtensionQuotaExceeded, schema.ValidationLayerSchema, "event.extensions", "extension data exceeds byte quota", "extensions.bytes"))
	}
	return issues
}

func inspectRawDocument(data []byte, maxDepth int) []issue {
	if len(data) == 0 {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var document any
	if err := decoder.Decode(&document); err != nil {
		return []issue{problem(CodeUnknownField, schema.ValidationLayerSchema, "$", "document is not valid JSON", "schema.decode")}
	}
	return walkRaw(document, reflect.TypeOf(schema.UnifiedEventV2{}), "$", 1, maxDepth)
}

func walkRaw(value any, expected reflect.Type, path string, depth, maxDepth int) []issue {
	if depth > maxDepth {
		return []issue{problem(CodeNestedDepthExceeded, schema.ValidationLayerSchema, path, "document exceeds maximum nesting depth", "nested.depth")}
	}
	for expected.Kind() == reflect.Pointer {
		expected = expected.Elem()
	}
	if value == nil {
		return nil
	}
	switch expected.Kind() {
	case reflect.Struct:
		if expected == reflect.TypeOf(schema.RegistrySchema{}) {
			return nil
		}
		object, ok := value.(map[string]any)
		if !ok {
			return nil
		}
		fields := jsonFields(expected)
		keys := make([]string, 0, len(object))
		for key := range object {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		var issues []issue
		for _, key := range keys {
			fieldType, exists := fields[key]
			childPath := key
			if path != "$" {
				childPath = strings.TrimPrefix(path, "$") + "." + key
			}
			childPath = strings.TrimPrefix(childPath, ".")
			if !exists {
				issues = append(issues, problem(CodeUnknownField, schema.ValidationLayerSchema, childPath, "field is not defined by UnifiedEventV2", "schema.unknown"))
				continue
			}
			issues = append(issues, walkRaw(object[key], fieldType, childPath, depth+1, maxDepth)...)
		}
		return issues
	case reflect.Slice, reflect.Array:
		array, ok := value.([]any)
		if !ok {
			return nil
		}
		var issues []issue
		for index, item := range array {
			issues = append(issues, walkRaw(item, expected.Elem(), fmt.Sprintf("%s[%d]", path, index), depth+1, maxDepth)...)
		}
		return issues
	case reflect.Map:
		return nil
	default:
		return nil
	}
}

func jsonFields(typ reflect.Type) map[string]reflect.Type {
	result := make(map[string]reflect.Type, typ.NumField())
	for index := 0; index < typ.NumField(); index++ {
		field := typ.Field(index)
		name := strings.Split(field.Tag.Get("json"), ",")[0]
		if name != "" && name != "-" {
			result[name] = field.Type
		}
	}
	return result
}

func lookupPath(document map[string]any, path string) (any, bool) {
	var current any = document
	for _, segment := range strings.Split(path, ".") {
		object, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		current, ok = object[segment]
		if !ok {
			return nil, false
		}
	}
	return current, true
}

func isMissingValue(value any) bool {
	if value == nil {
		return true
	}
	switch typed := value.(type) {
	case string:
		return strings.TrimSpace(typed) == ""
	case []any:
		return len(typed) == 0
	}
	return false
}

func isEmptyValue(value any) bool {
	if isMissingValue(value) {
		return true
	}
	switch typed := value.(type) {
	case map[string]any:
		return len(typed) == 0
	case []any:
		return len(typed) == 0
	}
	return false
}

func pathAuthorized(path string, authorized map[string]struct{}) bool {
	for candidate := range authorized {
		if path == candidate || strings.HasPrefix(path, candidate+".") || strings.HasPrefix(candidate, path+".") {
			return true
		}
	}
	return false
}

func fileHashCount(event schema.UnifiedEventV2) int {
	if event.Event.File == nil {
		return 0
	}
	return len(event.Event.File.Hashes)
}
