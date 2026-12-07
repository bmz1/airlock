//go:build linux

package guest

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
)

// prepareUserCommand builds an isolated *exec.Cmd in its own process group.
// When running as root on Linux, it invokes setpriv with a hardcoded minimal root
// environment (so user-supplied LD_PRELOAD/LD_AUDIT/LD_LIBRARY_PATH can never be
// honored by ld.so as uid=0), drops UID/GID/supplementary groups, clears the
// capability bounding set, sets PR_SET_NO_NEW_PRIVS, and only then changes directory
// (`env -C <cwd>`) and applies user environment variables (`env -i`) as uid=1000.
func prepareUserCommand(ctx context.Context, sandboxUser, cwd string, env []string, name string, args ...string) (*exec.Cmd, error) {
	if strings.ContainsRune(name, '=') {
		return nil, fmt.Errorf("invalid command name %q: must not contain '='", name)
	}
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
		envPath, err := exec.LookPath("env")
		if err != nil {
			return nil, fmt.Errorf("refusing to execute user command without env binary: %w", err)
		}
		// Place "--" immediately after env options (-i, -C <cwd>) and BEFORE NAME=VALUE
		// operands; POSIX/GNU env stops option parsing at the first NAME=VALUE operand, so
		// placing "--" before name would make env try to execute a binary literally named "--".
		privArgs := make([]string, 0, 14+len(env)+len(args))
		privArgs = append(privArgs,
			"--reuid="+strconv.FormatUint(uint64(uid), 10),
			"--regid="+strconv.FormatUint(uint64(gid), 10),
			"--clear-groups",
			"--inh-caps=-all",
			"--bounding-set=-all",
			"--no-new-privs",
			"--",
			envPath,
			"-i",
			"-C", cwd,
			"--",
		)
		privArgs = append(privArgs, env...)
		privArgs = append(privArgs, name)
		privArgs = append(privArgs, args...)
		cmd = exec.CommandContext(ctx, setprivPath, privArgs...)
		// Hardcoded minimal env for root-executed setpriv; user env & chdir happen after drop.
		cmd.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
	} else {
		cmd = exec.CommandContext(ctx, name, args...)
		cmd.Dir = cwd
		cmd.Env = env
	}

	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return killProcessGroup(cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	return cmd, nil
}
