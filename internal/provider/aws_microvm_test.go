package provider_test

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"

	"github.com/bmz1/airlock/internal/protocol"
	"github.com/bmz1/airlock/internal/provider"
)

func TestBuildMountSessionPolicyPrefixIsolation(t *testing.T) {
	policyJSON, err := provider.BuildMountSessionPolicy(protocol.MountSpec{
		Alias:  "team",
		Bucket: "shared-bucket",
		Prefix: "team-a",
		Mode:   "ro",
	})
	if err != nil {
		t.Fatalf("BuildMountSessionPolicy: %v", err)
	}

	var doc struct {
		Statement []struct {
			Action    []string       `json:"Action"`
			Resource  string         `json:"Resource"`
			Condition map[string]any `json:"Condition"`
		} `json:"Statement"`
	}
	if err := json.Unmarshal([]byte(policyJSON), &doc); err != nil {
		t.Fatalf("unmarshal policy: %v", err)
	}
	if len(doc.Statement) != 2 {
		t.Fatalf("expected 2 statements, got %d", len(doc.Statement))
	}

	// Trailing slash is mandatory so "team-a" cannot match sibling "team-a-secrets/*".
	objStmt := doc.Statement[1]
	wantResource := "arn:aws:s3:::shared-bucket/team-a/*"
	if objStmt.Resource != wantResource {
		t.Fatalf("object resource = %q, want %q", objStmt.Resource, wantResource)
	}
	if slices.Contains(objStmt.Action, "s3:PutObject") {
		t.Fatalf("ro mode must not grant PutObject: %v", objStmt.Action)
	}

	// Reject invalid mode.
	if _, err := provider.BuildMountSessionPolicy(protocol.MountSpec{
		Alias: "bad", Bucket: "shared-bucket", Mode: "RO",
	}); err == nil {
		t.Error("expected invalid mode to fail")
	}

	// Reject IAM wildcard / policy-variable / traversal injection in Prefix.
	for _, badPrefix := range []string{"*", "team-a*", "team-?", "${aws:username}", "a/../b", `a\b`} {
		if _, err := provider.BuildMountSessionPolicy(protocol.MountSpec{
			Alias: "bad", Bucket: "shared-bucket", Prefix: badPrefix, Mode: "ro",
		}); err == nil {
			t.Errorf("expected BuildMountSessionPolicy to reject prefix %q", badPrefix)
		}
	}
}

func TestAWSMicroVMProviderGuards(t *testing.T) {
	p := provider.NewAWSMicroVMProvider(provider.AWSConfig{
		AWSConfig:          aws.Config{Region: "us-east-1"},
		MountAssumeRoleARN: "arn:aws:iam::123456789012:role/mount",
		// Intentionally empty AllowedS3Buckets to verify fail-closed behavior.
	})

	if _, err := p.AuthHeaders(t.Context(), "vm-1", provider.InternalHookPort); err == nil {
		t.Error("expected port 9000 to be forbidden")
	}
	if _, err := p.AuthHeaders(t.Context(), "vm-1", 70000); err == nil {
		t.Error("expected port 70000 to be rejected")
	}
	if _, err := p.ScopeS3Credentials(t.Context(), protocol.MountSpec{
		Alias:  "data",
		Bucket: "any-bucket",
	}); err == nil {
		t.Error("expected ScopeS3Credentials to fail closed when AllowedS3Buckets is empty")
	}

	// SnapshotBucket must NEVER be mountable even if misconfigured in AllowedS3Buckets.
	pWithSnap := provider.NewAWSMicroVMProvider(provider.AWSConfig{
		AWSConfig:          aws.Config{Region: "us-east-1"},
		MountAssumeRoleARN: "arn:aws:iam::123456789012:role/mount",
		SnapshotBucket:     "airlock-state-internal",
		AllowedS3Buckets:   []string{"airlock-state-internal", "user-data-bucket"},
	})
	if _, err := pWithSnap.ScopeS3Credentials(t.Context(), protocol.MountSpec{
		Alias:  "state",
		Bucket: "airlock-state-internal",
	}); err == nil {
		t.Error("expected SnapshotBucket mount to be explicitly denied")
	}
}
