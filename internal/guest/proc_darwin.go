//go:build darwin

package guest

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"syscall"
)

// prepareUserCommand builds an isolated *exec.Cmd in its own process group on macOS.
func prepareUserCommand(ctx context.Context, sandboxUser, cwd string, env []string, name string, args ...string) (*exec.Cmd, error) {
	if strings.ContainsRune(name, '=') {
		return nil, fmt.Errorf("invalid command name %q: must not contain '='", name)
	}
	uid, gid, drop, err := lookupSandboxUIDGID(sandboxUser)
	if err != nil {
		return nil, err
	}

	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = cwd
	cmd.Env = env
	attr := &syscall.SysProcAttr{
		Setpgid: true,
	}
	if drop {
		attr.Credential = &syscall.Credential{
			Uid:         uid,
			Gid:         gid,
			NoSetGroups: true,
		}
	}
	cmd.SysProcAttr = attr
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return killProcessGroup(cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	return cmd, nil
}
