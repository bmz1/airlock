//go:build linux

package guest

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/user"
	"strings"
	"testing"

	"github.com/bmz1/airlock/internal/protocol"
)

func TestRootGuestCommand(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to verify the privilege drop")
	}
	account, err := user.Lookup("nobody")
	if err != nil {
		t.Fatal(err)
	}
	workspace, err := os.MkdirTemp("/tmp", "airlock-uid-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(workspace)
	if err := os.Chmod(workspace, 0755); err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(Config{WorkspaceDir: workspace, SandboxUser: account.Username, DaemonSecret: "test-secret"})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Shutdown(t.Context())
	req := httptest.NewRequest("POST", "/cmd", strings.NewReader(`{"command":"id","args":["-u"],"wait":true}`))
	req.Header.Set(protocol.HeaderDaemonSecret, "test-secret")
	out := httptest.NewRecorder()
	srv.DataHandler().ServeHTTP(out, req)
	var info protocol.CommandInfo
	if err := json.Unmarshal(out.Body.Bytes(), &info); err != nil {
		t.Fatal(err)
	}
	if out.Code != 200 || strings.TrimSpace(info.Stdout) != account.Uid {
		t.Fatalf("guest command: %d %s", out.Code, out.Body)
	}
}
