//go:build linux

package guest

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"syscall"
)

// prepareUserCommand builds an isolated *exec.Cmd in its own process group.
// When running as root on Linux, it drops UID/GID/supplementary groups, clears the
// capability bounding set, and sets PR_SET_NO_NEW_PRIVS via setpriv (failing closed
// if setpriv or sandboxUser is unavailable).
func prepareUserCommand(ctx context.Context, sandboxUser, name string, args ...string) (*exec.Cmd, error) {
	uid, gid, drop, err := lookupSandboxUIDGID(sandboxUser)
	if err != nil {
		return nil, err
	}

	var cmd *exec.Cmd
	if drop {
		setprivPath, err := exec.LookPath("setpriv")
		if err != nil {
			return nil, fmt.Errorf("refusing to execute user command without setpriv (NO_NEW_PRIVS / bounding cap drop): %w", err)
		}
		privArgs := make([]string, 0, 9+len(args))
		privArgs = append(privArgs,
			"--reuid="+strconv.FormatUint(uint64(uid), 10),
			"--regid="+strconv.FormatUint(uint64(gid), 10),
			"--clear-groups",
			"--inh-caps=-all",
			"--bounding-set=-all",
			"--no-new-privs",
			"--",
			name,
		)
		privArgs = append(privArgs, args...)
		cmd = exec.CommandContext(ctx, setprivPath, privArgs...)
	} else {
		cmd = exec.CommandContext(ctx, name, args...)
	}

	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}
	return cmd, nil
}
