package core

import "context"

type tenantCtxKey struct{}

// WithTenant attaches a tenant identifier to ctx so SandboxService enforces
// tenant ownership across sandboxes and snapshots.
func WithTenant(ctx context.Context, tenantID string) context.Context {
	if tenantID == "" {
		return ctx
	}
	return context.WithValue(ctx, tenantCtxKey{}, tenantID)
}

// TenantFromContext extracts the authenticated tenant ID from ctx, or "" for
// single-tenant / internal system callers (such as the background reaper).
func TenantFromContext(ctx context.Context) string {
	v, _ := ctx.Value(tenantCtxKey{}).(string)
	return v
}
