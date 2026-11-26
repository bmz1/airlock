package guest

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/bmz1/airlock/internal/protocol"
)

// GitManager runs workspace-confined, unprivileged git operations without persisting credentials.
type GitManager struct {
	fsMgr        *FSManager
	workspaceDir string
	sandboxUser  string
}

// NewGitManager creates a GitManager rooted at fsMgr's workspace.
func NewGitManager(fsMgr *FSManager, sandboxUser string) *GitManager {
	return &GitManager{
		fsMgr:        fsMgr,
		workspaceDir: fsMgr.workspaceDir,
		sandboxUser:  sandboxUser,
	}
}

func (g *GitManager) resolveExistingRepoDir(dir string) (string, error) {
	rel, err := resolveRelPath(g.workspaceDir, "", dir)
	if err != nil {
		return "", err
	}
	if rel != "." {
		if _, err := g.fsMgr.root.Stat(rel); err != nil {
			return "", fmt.Errorf("repo dir %q invalid or escapes workspace: %w", dir, err)
		}
	}
	return resolveConfinedDir(g.workspaceDir, rel)
}

// Clone clones a repository into dest inside workspaceDir, guarding against option injection.
func (g *GitManager) Clone(ctx context.Context, req protocol.GitCloneRequest) (string, error) {
	if err := validateNoLeadingDash("git url", req.URL); err != nil {
		return "", err
	}
	if req.Revision != "" {
		if err := validateNoLeadingDash("git revision", req.Revision); err != nil {
			return "", err
		}
	}

	destRel, err := resolveRelPath(g.workspaceDir, "", req.Dest)
	if err != nil {
		return "", fmt.Errorf("invalid clone destination: %w", err)
	}
	if parent := filepath.Dir(destRel); parent != "." && destRel != "." {
		if err := g.fsMgr.MkdirAll(parent, 0o755); err != nil {
			return "", err
		}
		if _, err := g.fsMgr.root.Stat(parent); err != nil {
			return "", fmt.Errorf("clone destination parent escapes workspace: %w", err)
		}
	}
	dest, err := resolveConfinedDir(g.workspaceDir, destRel)
	if err != nil {
		return "", fmt.Errorf("invalid clone destination: %w", err)
	}

	args := []string{"clone"}
	depth := req.Depth
	if depth == 0 && !req.FullHistory {
		depth = 1
	}
	if depth > 0 {
		args = append(args, "--depth", strconv.Itoa(depth))
	}
	if req.Revision != "" {
		args = append(args, "--branch", req.Revision, "--single-branch")
	}
	args = append(args, "--", req.URL, dest)

	out, err := g.runGit(ctx, g.workspaceDir, req.Username, req.Password, args...)
	if err != nil {
		return "", fmt.Errorf("git clone: %w: %s", err, strings.TrimSpace(out))
	}
	return dest, nil
}

// Status inspects branch, HEAD, and dirty files in a workspace repository.
func (g *GitManager) Status(ctx context.Context, dir string) (protocol.GitStatusResponse, error) {
	repoDir, err := g.resolveExistingRepoDir(dir)
	if err != nil {
		return protocol.GitStatusResponse{}, fmt.Errorf("invalid repo dir: %w", err)
	}

	branchOut, err := g.runGit(ctx, repoDir, "", "", "symbolic-ref", "--short", "HEAD")
	if err != nil {
		// Detached HEAD fallback.
		branchOut, err = g.runGit(ctx, repoDir, "", "", "rev-parse", "--abbrev-ref", "HEAD")
		if err != nil {
			return protocol.GitStatusResponse{}, fmt.Errorf("git branch: %w: %s", err, strings.TrimSpace(branchOut))
		}
	}
	// Empty repositories have no HEAD commit yet; tolerate missing rev-parse HEAD.
	headOut, headErr := g.runGit(ctx, repoDir, "", "", "rev-parse", "--short", "HEAD")
	head := ""
	if headErr == nil {
		head = strings.TrimSpace(headOut)
	}

	porcelain, err := g.runGit(ctx, repoDir, "", "", "status", "--porcelain")
	if err != nil {
		return protocol.GitStatusResponse{}, fmt.Errorf("git status: %w: %s", err, strings.TrimSpace(porcelain))
	}

	resp := protocol.GitStatusResponse{
		Branch: strings.TrimSpace(branchOut),
		Head:   head,
		Clean:  true,
	}
	for line := range strings.SplitSeq(porcelain, "\n") {
		if len(line) < 4 {
			continue
		}
		resp.Clean = false
		code := line[:2]
		file := strings.TrimSpace(line[3:])
		switch {
		case code == "??":
			resp.Untracked = append(resp.Untracked, file)
		case strings.ContainsAny(code, "U") || code == "AA" || code == "DD":
			resp.Unmerged = append(resp.Unmerged, file)
		case strings.ContainsAny(code, "RC"):
			resp.Renamed = append(resp.Renamed, file)
		case strings.Contains(code, "D"):
			resp.Deleted = append(resp.Deleted, file)
		case strings.Contains(code, "A"):
			resp.Added = append(resp.Added, file)
		default:
			resp.Modified = append(resp.Modified, file)
		}
	}
	return resp, nil
}

// Diff returns the unified git diff for a repo inside workspaceDir.
func (g *GitManager) Diff(ctx context.Context, dir string) (string, error) {
	repoDir, err := g.resolveExistingRepoDir(dir)
	if err != nil {
		return "", fmt.Errorf("invalid repo dir: %w", err)
	}
	out, err := g.runGit(ctx, repoDir, "", "", "diff")
	if err != nil {
		return "", fmt.Errorf("git diff: %w: %s", err, strings.TrimSpace(out))
	}
	return out, nil
}

// Commit stages selected paths (or all paths) and creates a commit.
func (g *GitManager) Commit(ctx context.Context, req protocol.GitCommitRequest) (protocol.GitCommitResponse, error) {
	if strings.TrimSpace(req.Message) == "" {
		return protocol.GitCommitResponse{}, errors.New("commit message is required")
	}
	repoDir, err := g.resolveExistingRepoDir(req.Dir)
	if err != nil {
		return protocol.GitCommitResponse{}, fmt.Errorf("invalid repo dir: %w", err)
	}

	if len(req.Paths) == 0 {
		if out, err := g.runGit(ctx, repoDir, "", "", "add", "-A"); err != nil {
			return protocol.GitCommitResponse{}, fmt.Errorf("git add: %w: %s", err, strings.TrimSpace(out))
		}
	} else {
		addArgs := append([]string{"add", "--"}, req.Paths...)
		if out, err := g.runGit(ctx, repoDir, "", "", addArgs...); err != nil {
			return protocol.GitCommitResponse{}, fmt.Errorf("git add: %w: %s", err, strings.TrimSpace(out))
		}
	}

	authorName := cmp.Or(req.AuthorName, "Airlock Sandbox")
	authorEmail := cmp.Or(req.AuthorEmail, "sandbox@airlock.local")

	out, err := g.runGit(ctx, repoDir, "", "",
		"-c", "user.name="+authorName,
		"-c", "user.email="+authorEmail,
		"commit", "-m", req.Message,
	)
	if err != nil {
		return protocol.GitCommitResponse{}, fmt.Errorf("git commit: %w: %s", err, strings.TrimSpace(out))
	}
	sha, _ := g.runGit(ctx, repoDir, "", "", "rev-parse", "HEAD")
	return protocol.GitCommitResponse{
		CommitSHA: strings.TrimSpace(sha),
		Output:    strings.TrimSpace(out),
	}, nil
}

// Push pushes commits using an ephemeral GIT_ASKPASS helper that is immediately deleted.
func (g *GitManager) Push(ctx context.Context, req protocol.GitPushRequest) (string, error) {
	repoDir, err := g.resolveExistingRepoDir(req.Dir)
	if err != nil {
		return "", fmt.Errorf("invalid repo dir: %w", err)
	}
	remote := cmp.Or(req.Remote, "origin")
	if err := validateNoLeadingDash("git remote", remote); err != nil {
		return "", err
	}
	if req.Branch != "" {
		if err := validateNoLeadingDash("git branch", req.Branch); err != nil {
			return "", err
		}
	}

	args := []string{"push"}
	if req.Force {
		args = append(args, "--force-with-lease")
	}
	args = append(args, "--", remote)
	if req.Branch != "" {
		args = append(args, req.Branch)
	}
	out, err := g.runGit(ctx, repoDir, req.Username, req.Password, args...)
	if err != nil {
		return "", fmt.Errorf("git push: %w: %s", err, strings.TrimSpace(out))
	}
	return strings.TrimSpace(out), nil
}

func (g *GitManager) runGit(ctx context.Context, dir, username, password string, args ...string) (string, error) {
	// Disable repository-controlled hooks, fsmonitor, and credential helpers so
	// workspace repos cannot execute arbitrary code or read GIT_ASKPASS_PASS.
	safeArgs := make([]string, 0, 6+len(args))
	safeArgs = append(safeArgs,
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.fsmonitor=false",
		"-c", "credential.helper=",
	)
	safeArgs = append(safeArgs, args...)

	cmd, err := prepareUserCommand(ctx, g.sandboxUser, "git", safeArgs...)
	if err != nil {
		return "", err
	}
	cmd.Dir = dir

	extraEnv := map[string]string{
		"GIT_TERMINAL_PROMPT": "0",
	}
	env := buildSanitizedEnv(g.workspaceDir, extraEnv)

	if password != "" {
		askpassFile, err := createAskPassHelper(g.sandboxUser)
		if err != nil {
			return "", fmt.Errorf("create askpass helper: %w", err)
		}
		defer os.Remove(askpassFile)

		u := cmp.Or(username, "x-access-token")
		env = append(env,
			"GIT_ASKPASS="+askpassFile,
			"GIT_ASKPASS_USER="+u,
			"GIT_ASKPASS_PASS="+password,
		)
	}
	cmd.Env = env

	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err = cmd.Run()
	return buf.String(), err
}

func createAskPassHelper(sandboxUser string) (string, error) {
	f, err := os.CreateTemp("", "airlock-askpass-*")
	if err != nil {
		return "", err
	}
	script := "#!/bin/sh\ncase \"$1\" in\n  *Username*) printf '%s\\n' \"$GIT_ASKPASS_USER\" ;;\n  *) printf '%s\\n' \"$GIT_ASKPASS_PASS\" ;;\nesac\n"
	if _, err := f.WriteString(script); err != nil {
		f.Close()
		os.Remove(f.Name())
		return "", err
	}
	if err := f.Chmod(0o700); err != nil {
		f.Close()
		os.Remove(f.Name())
		return "", err
	}
	if uid, gid, drop, err := lookupSandboxUIDGID(sandboxUser); err == nil && drop {
		if err := f.Chown(int(uid), int(gid)); err != nil {
			f.Close()
			os.Remove(f.Name())
			return "", err
		}
	}
	if err := f.Close(); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

func validateNoLeadingDash(field, val string) error {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return fmt.Errorf("%s is required", field)
	}
	if strings.HasPrefix(trimmed, "-") {
		return fmt.Errorf("%s must not start with '-'", field)
	}
	return nil
}
