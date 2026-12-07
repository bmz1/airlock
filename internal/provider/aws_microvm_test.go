package provider_test

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"

	"github.com/bmz1/airlock/internal/protocol"
	"github.com/bmz1/airlock/internal/provider"
)

func TestBuildMountSessionPolicyS3FilesIsolation(t *testing.T) {
	policyJSON, err := provider.BuildMountSessionPolicy(protocol.MountSpec{
		Alias:         "datasets",
		FileSystemID:  "fs-0123456789abcdef0",
		AccessPointID: "fsap-0123456789abcdef0",
		Subpath:       "team-a",
		Mode:          "ro",
		Region:        "us-east-1",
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
		t.Fatalf("expected 2 statements (client + endpoint), got %d", len(doc.Statement))
	}

	stmt := doc.Statement[0]
	wantResource := "arn:aws:s3files:us-east-1:*:file-system/fs-0123456789abcdef0"
	if stmt.Resource != wantResource {
		t.Fatalf("resource = %q, want %q", stmt.Resource, wantResource)
	}
	if slices.Contains(stmt.Action, "s3files:ClientWrite") {
		t.Fatalf("ro mode must not grant s3files:ClientWrite: %v", stmt.Action)
	}
	if _, ok := stmt.Condition["ArnLike"]; !ok {
		t.Fatalf("expected ArnLike AccessPointArn condition, got %+v", stmt.Condition)
	}
	if !slices.Contains(doc.Statement[1].Action, "s3files-endpoint:*") {
		t.Fatalf("expected s3files-endpoint:* in second statement, got %v", doc.Statement[1].Action)
	}

	// rw mode grants ClientWrite.
	rwJSON, err := provider.BuildMountSessionPolicy(protocol.MountSpec{
		Alias:        "out",
		FileSystemID: "fs-0123456789abcdef0",
		Mode:         "rw",
	})
	if err != nil {
		t.Fatalf("rw BuildMountSessionPolicy: %v", err)
	}
	if err := json.Unmarshal([]byte(rwJSON), &doc); err != nil {
		t.Fatalf("unmarshal rw policy: %v", err)
	}
	if !slices.Contains(doc.Statement[0].Action, "s3files:ClientWrite") {
		t.Fatalf("rw mode must grant s3files:ClientWrite: %v", doc.Statement[0].Action)
	}

	// Reject invalid mode.
	if _, err := provider.BuildMountSessionPolicy(protocol.MountSpec{
		Alias: "bad", FileSystemID: "fs-0123456789abcdef0", Mode: "RO",
	}); err == nil {
		t.Error("expected invalid mode to fail")
	}

	// Reject malformed filesystem IDs, access points, regions, and subpaths.
	for _, bad := range []protocol.MountSpec{
		{Alias: "bad", FileSystemID: "fs-*"},
		{Alias: "bad", FileSystemID: "my-bucket"},
		{Alias: "bad", FileSystemID: "fs-0123456789abcdef0", AccessPointID: "fsap-bad*"},
		{Alias: "bad", FileSystemID: "fs-0123456789abcdef0", Subpath: "a/../b"},
		{Alias: "bad", FileSystemID: "fs-0123456789abcdef0", Subpath: "a,rw"},
		{Alias: "bad", FileSystemID: "fs-0123456789abcdef0", Region: "us-east-1,rw"},
	} {
		if _, err := provider.BuildMountSessionPolicy(bad); err == nil {
			t.Errorf("expected BuildMountSessionPolicy to reject %+v", bad)
		}
	}
}

func TestAWSMicroVMProviderGuards(t *testing.T) {
	p := provider.NewAWSMicroVMProvider(provider.AWSConfig{
		AWSConfig:          aws.Config{Region: "us-east-1"},
		MountAssumeRoleARN: "arn:aws:iam::123456789012:role/mount",
		// Intentionally empty AllowedS3FileSystems to verify fail-closed behavior.
	})

	if _, err := p.AuthHeaders(t.Context(), "vm-1", provider.InternalHookPort); err == nil {
		t.Error("expected port 9000 to be forbidden")
	}
	if _, err := p.AuthHeaders(t.Context(), "vm-1", 70000); err == nil {
		t.Error("expected port 70000 to be rejected")
	}
	if _, err := p.ScopeS3Credentials(t.Context(), protocol.MountSpec{
		Alias:        "data",
		FileSystemID: "fs-0123456789abcdef0",
	}); err == nil {
		t.Error("expected ScopeS3Credentials to fail closed when AllowedS3FileSystems is empty")
	}

	pAllowed := provider.NewAWSMicroVMProvider(provider.AWSConfig{
		AWSConfig:            aws.Config{Region: "us-east-1"},
		MountAssumeRoleARN:   "arn:aws:iam::123456789012:role/mount",
		AllowedS3FileSystems: []string{"fs-0123456789abcdef0"},
	})
	if _, err := pAllowed.ScopeS3Credentials(t.Context(), protocol.MountSpec{
		Alias:        "other",
		FileSystemID: "fs-fedcba9876543210",
	}); err == nil {
		t.Error("expected unallowlisted fileSystemId to be denied")
	}
}
