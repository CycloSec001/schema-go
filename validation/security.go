package validation

import (
	"reflect"

	ownershipsource "github.com/CycloSec001/schema-go/v2/ownership"
	"github.com/CycloSec001/schema-go/v2/profiles"
	"github.com/CycloSec001/schema-go/v2/schema"
)

func validateSecurity(event schema.UnifiedEventV2, ctx Context, profile profiles.Descriptor, ownership ownershipsource.Manifest) []issue {
	issues := validateTenant(event, ctx)
	issues = append(issues, validateForbidden(eventDocument(event), profile, ctx.AuthorizedPaths)...)
	if event.Pipeline.Stage != profile.Stage {
		issues = append(issues, problem(CodeStageInvalid, schema.ValidationLayerSecurity, "pipeline.stage", "stage does not match validation profile", "profile.stage"))
	}
	if event.Pipeline.RootEventID != nil && *event.Pipeline.RootEventID != event.Event.ID && len(event.Pipeline.ParentEventIDs) == 0 {
		issues = append(issues, problem(CodeOwnerViolation, schema.ValidationLayerSecurity, "pipeline.root_event_id", "ordinary telemetry root must equal event.id", "lineage.root"))
	}
	if (profile.ID == schema.ValidationProfileParsedV2 || profile.ID == schema.ValidationProfileEnrichedV2) && ctx.Previous == nil {
		issues = append(issues, problem(CodePreviousSnapshotMissing, schema.ValidationLayerSecurity, "$", "profile transition requires a trusted previous snapshot", "ownership.previous"))
	}
	if ctx.Previous != nil {
		issues = append(issues, compareOwnership(*ctx.Previous, event, ctx, ownership)...)
	}
	if len(event.Pipeline.Processing) == 0 && profile.ID != schema.ValidationProfileAgentV2 {
		issues = append(issues, problem(CodeRequiredMissing, schema.ValidationLayerSecurity, "pipeline.processing", "profile requires a processing entry", "processing.required"))
	} else if len(event.Pipeline.Processing) > 0 {
		last := event.Pipeline.Processing[len(event.Pipeline.Processing)-1]
		if last.Stage != profile.Stage {
			issues = append(issues, problem(CodeStageInvalid, schema.ValidationLayerSecurity, "pipeline.processing", "final processing entry must match the current stage", "processing.stage"))
		}
		if ctx.Producer.Name != "" && last.Service.Name != ctx.Producer.Name {
			issues = append(issues, problem(CodeOwnerViolation, schema.ValidationLayerSecurity, "pipeline.processing", "final processing service does not match producer identity", "processing.producer"))
		}
	}
	return issues
}

func validateTenant(event schema.UnifiedEventV2, ctx Context) []issue {
	if event.Transport.TenantID == nil {
		if ctx.Auth.Established {
			return []issue{problem(CodeTenantMismatch, schema.ValidationLayerSecurity, "transport.tenant_id", "authenticated boundary requires canonical tenant", "tenant.required")}
		}
		return nil
	}
	tenant := *event.Transport.TenantID
	mismatch := func(candidate schema.TenantID) bool { return candidate != "" && candidate != tenant }
	if (ctx.Auth.Established && mismatch(ctx.Auth.TenantID)) || mismatch(ctx.Transport.BatchTenant) {
		value := problem(CodeTenantMismatch, schema.ValidationLayerSecurity, "transport.tenant_id", "tenant does not match authenticated or batch context", "tenant.binding")
		value.disposition = schema.DispositionSecurityQuarantine
		value.scope = schema.ValidationScopeEvent
		return []issue{value}
	}
	if ctx.Previous != nil && ctx.Previous.Transport.TenantID != nil && *ctx.Previous.Transport.TenantID != tenant {
		value := problem(CodeTenantMismatch, schema.ValidationLayerSecurity, "transport.tenant_id", "tenant changed from the trusted previous snapshot", "tenant.immutable")
		value.disposition = schema.DispositionSecurityQuarantine
		return []issue{value}
	}
	return nil
}

func compareOwnership(previous, current schema.UnifiedEventV2, ctx Context, manifest ownershipsource.Manifest) []issue {
	before := eventDocument(previous)
	after := eventDocument(current)
	var issues []issue
	for _, prefix := range manifest.ImmutablePrefixes {
		oldValue, oldExists := lookupPath(before, prefix)
		newValue, newExists := lookupPath(after, prefix)
		if oldExists && (!newExists || !reflect.DeepEqual(oldValue, newValue)) {
			issues = append(issues, problem(CodeImmutableModified, schema.ValidationLayerSecurity, prefix, "immutable field changed from the trusted previous snapshot", "ownership.immutable"))
		}
	}
	for _, prefix := range manifest.SingleWritePrefixes {
		oldValue, oldExists := lookupPath(before, prefix)
		newValue, newExists := lookupPath(after, prefix)
		if oldExists && !isEmptyValue(oldValue) && (!newExists || !reflect.DeepEqual(oldValue, newValue)) {
			issues = append(issues, problem(CodeImmutableModified, schema.ValidationLayerSecurity, prefix, "single-write field was overwritten", "ownership.single_write"))
		}
	}
	for _, prefix := range manifest.AppendOnlyPrefixes {
		oldValue, oldExists := lookupPath(before, prefix)
		newValue, newExists := lookupPath(after, prefix)
		if oldExists && !appendOnly(oldValue, newValue, newExists) {
			issues = append(issues, problem(CodeImmutableModified, schema.ValidationLayerSecurity, prefix, "append-only history was edited or truncated", "ownership.append_only"))
		}
	}
	if len(ctx.AuthorizedPaths) > 0 {
		for _, prefix := range manifest.SnapshotPrefixes {
			oldValue, _ := lookupPath(before, prefix)
			newValue, _ := lookupPath(after, prefix)
			if !reflect.DeepEqual(oldValue, newValue) && !pathAuthorized(prefix, ctx.AuthorizedPaths) {
				issues = append(issues, problem(CodeOwnerViolation, schema.ValidationLayerSecurity, prefix, "producer is not authorized to replace this owned snapshot", "ownership.snapshot"))
			}
		}
	}
	return deduplicateIssues(issues)
}

func appendOnly(oldValue, newValue any, newExists bool) bool {
	if !newExists {
		return false
	}
	oldItems, oldOK := oldValue.([]any)
	newItems, newOK := newValue.([]any)
	if !oldOK || !newOK || len(newItems) < len(oldItems) {
		return false
	}
	for index := range oldItems {
		if !reflect.DeepEqual(oldItems[index], newItems[index]) {
			return false
		}
	}
	return true
}

func deduplicateIssues(values []issue) []issue {
	seen := map[string]struct{}{}
	result := make([]issue, 0, len(values))
	for _, value := range values {
		key := string(value.code) + "\x00" + value.path
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		result = append(result, value)
	}
	return result
}
