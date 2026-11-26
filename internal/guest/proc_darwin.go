//go:build darwin

package guest

import (
	"context"
	"os/exec"
	"syscall"
)

// prepareUserCommand builds an isolated *exec.Cmd in its own process group on macOS.
func prepareUserCommand(ctx context.Context, sandboxUser, name string, args ...string) (*exec.Cmd, error) {
	uid, gid, drop, err := lookupSandboxUIDGID(sandboxUser)
	if err != nil {
		return nil, err
	}

	cmd := exec.CommandContext(ctx, name, args...)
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
	return cmd, nil
}
