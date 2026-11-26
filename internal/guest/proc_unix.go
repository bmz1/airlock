//go:build linux || darwin

package guest

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"syscall"
)

func lookupSandboxUIDGID(sandboxUser string) (uid, gid uint32, ok bool, err error) {
	if os.Geteuid() != 0 {
		return 0, 0, false, nil
	}
	if sandboxUser == "" {
		return 0, 0, false, fmt.Errorf("refusing to execute user command as root: sandbox user is not configured")
	}
	u, err := user.Lookup(sandboxUser)
	if err != nil {
		return 0, 0, false, fmt.Errorf("lookup sandbox user %q: %w", sandboxUser, err)
	}
	parsedUID, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return 0, 0, false, fmt.Errorf("parse uid for %q: %w", sandboxUser, err)
	}
	parsedGID, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return 0, 0, false, fmt.Errorf("parse gid for %q: %w", sandboxUser, err)
	}
	if parsedUID == 0 {
		return 0, 0, false, fmt.Errorf("refusing to execute user command with uid 0 (%q)", sandboxUser)
	}
	return uint32(parsedUID), uint32(parsedGID), true, nil
}

// configureProcessGroup isolates child commands into their own process group and fails closed
// if running as root without a valid non-root sandboxUser.
func configureProcessGroup(cmd *exec.Cmd, sandboxUser string) error {
	attr := &syscall.SysProcAttr{
		Setpgid: true,
	}

	uid, gid, drop, err := lookupSandboxUIDGID(sandboxUser)
	if err != nil {
		return err
	}
	if drop {
		attr.Credential = &syscall.Credential{
			Uid:         uid,
			Gid:         gid,
			NoSetGroups: true,
		}
	}

	cmd.SysProcAttr = attr
	return nil
}

func killProcessGroup(pid int, sig syscall.Signal) error {
	if pid <= 0 {
		return nil
	}
	return syscall.Kill(-pid, sig)
}
