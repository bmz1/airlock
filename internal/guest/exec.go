package guest

import (
	"bufio"
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/bmz1/airlock/internal/protocol"
)

const (
	defaultCommandTimeout = 5 * time.Minute
	maxRetainedBytes      = 2 * 1024 * 1024 // 2 MiB per stream in memory
	maxRetainedChunks     = 4096            // Bounded log chunk ring buffer
	maxRetainedCommands   = 500             // Evict oldest finished commands beyond this limit
	pipeDrainGracePeriod  = 500 * time.Millisecond
)

type managedCommand struct {
	mu       sync.RWMutex
	info     protocol.CommandInfo
	stdout   strings.Builder
	stderr   strings.Builder
	pid      int
	cancel   context.CancelFunc
	finished bool
	done     chan struct{}
	chunks   []protocol.LogChunk
	subs     map[chan protocol.LogChunk]struct{}
}

func (m *managedCommand) appendChunk(stream, data string) {
	chunk := protocol.LogChunk{
		Stream:    stream,
		Data:      data,
		Timestamp: time.Now().UTC(),
	}

	m.mu.Lock()
	if stream == "stdout" {
		if m.stdout.Len()+len(data) <= maxRetainedBytes {
			m.stdout.WriteString(data)
		} else {
			m.info.Truncated = true
		}
	} else {
		if m.stderr.Len()+len(data) <= maxRetainedBytes {
			m.stderr.WriteString(data)
		} else {
			m.info.Truncated = true
		}
	}
	if len(m.chunks) >= maxRetainedChunks {
		// Drop oldest quarter to amortize shifts and cap memory.
		drop := maxRetainedChunks / 4
		m.chunks = append(m.chunks[:0], m.chunks[drop:]...)
		m.info.Truncated = true
	}
	m.chunks = append(m.chunks, chunk)
	for ch := range m.subs {
		select {
		case ch <- chunk:
		default:
		}
	}
	m.mu.Unlock()
}

func (m *managedCommand) snapshot() protocol.CommandInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cp := m.info
	cp.Stdout = m.stdout.String()
	cp.Stderr = m.stderr.String()
	if m.info.ExitCode != nil {
		cp.ExitCode = new(*m.info.ExitCode)
	}
	if m.info.FinishedAt != nil {
		cp.FinishedAt = new(*m.info.FinishedAt)
	}
	return cp
}

// ProcessManager owns command lifecycles inside the MicroVM.
type ProcessManager struct {
	fsMgr        *FSManager
	workspaceDir string
	sandboxUser  string

	mu       sync.RWMutex
	cmds     map[string]*managedCommand
	cmdOrder []string
}

// NewProcessManager constructs a ProcessManager rooted at fsMgr's workspace.
func NewProcessManager(fsMgr *FSManager, sandboxUser string) *ProcessManager {
	return &ProcessManager{
		fsMgr:        fsMgr,
		workspaceDir: fsMgr.workspaceDir,
		sandboxUser:  sandboxUser,
		cmds:         make(map[string]*managedCommand),
	}
}

// Run starts a command either synchronously (Wait=true) or asynchronously/detached.
func (pm *ProcessManager) Run(ctx context.Context, req protocol.ExecRequest) (protocol.CommandInfo, error) {
	if strings.TrimSpace(req.Command) == "" {
		return protocol.CommandInfo{}, errors.New("command is required")
	}

	relCwd, err := resolveRelPath(pm.workspaceDir, "", req.Cwd)
	if err != nil {
		return protocol.CommandInfo{}, fmt.Errorf("invalid cwd: %w", err)
	}
	if relCwd != "." {
		if err := pm.fsMgr.MkdirAll(relCwd, 0o755); err != nil {
			return protocol.CommandInfo{}, fmt.Errorf("prepare cwd: %w", err)
		}
		if _, err := pm.fsMgr.root.Stat(relCwd); err != nil {
			return protocol.CommandInfo{}, fmt.Errorf("cwd escapes workspace: %w", err)
		}
	}
	cwd, err := resolveConfinedDir(pm.workspaceDir, relCwd)
	if err != nil {
		return protocol.CommandInfo{}, fmt.Errorf("invalid cwd: %w", err)
	}

	var runCtx context.Context
	var cancel context.CancelFunc
	switch {
	case req.Detached:
		runCtx, cancel = context.WithCancel(context.Background())
	case !req.Wait:
		// Async non-detached commands must outlive the HTTP request that spawned them.
		timeout := defaultCommandTimeout
		if req.TimeoutSec > 0 {
			timeout = time.Duration(req.TimeoutSec) * time.Second
		}
		runCtx, cancel = context.WithTimeout(context.Background(), timeout)
	default:
		timeout := defaultCommandTimeout
		if req.TimeoutSec > 0 {
			timeout = time.Duration(req.TimeoutSec) * time.Second
		}
		runCtx, cancel = context.WithTimeout(ctx, timeout)
	}

	cmd, err := prepareUserCommand(runCtx, pm.sandboxUser, req.Command, req.Args...)
	if err != nil {
		cancel()
		return protocol.CommandInfo{}, err
	}
	cmd.Dir = cwd
	cmd.Env = buildSanitizedEnv(pm.workspaceDir, req.Env)

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return protocol.CommandInfo{}, fmt.Errorf("stdout pipe: %w", err)
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		cancel()
		return protocol.CommandInfo{}, fmt.Errorf("stderr pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		cancel()
		return protocol.CommandInfo{}, fmt.Errorf("start command: %w", err)
	}

	id := "cmd_" + strings.ToLower(rand.Text()[:16])
	mc := &managedCommand{
		info: protocol.CommandInfo{
			ID:        id,
			Command:   req.Command,
			Args:      req.Args,
			Cwd:       cwd,
			Status:    protocol.CommandStatusRunning,
			StartedAt: time.Now().UTC(),
		},
		pid:    cmd.Process.Pid,
		cancel: cancel,
		done:   make(chan struct{}),
		subs:   make(map[chan protocol.LogChunk]struct{}),
	}

	pm.mu.Lock()
	pm.cmds[id] = mc
	pm.cmdOrder = append(pm.cmdOrder, id)
	pm.evictOldFinishedLocked()
	pm.mu.Unlock()

	var ioWG sync.WaitGroup
	ioWG.Go(func() { streamPipe(stdoutPipe, "stdout", mc) })
	ioWG.Go(func() { streamPipe(stderrPipe, "stderr", mc) })

	go func() {
		// Wait for the child process first so a grandchild inheriting stdout/stderr
		// cannot block reaping indefinitely.
		waitErr := cmd.Wait()

		ioDone := make(chan struct{})
		go func() {
			ioWG.Wait()
			close(ioDone)
		}()
		select {
		case <-ioDone:
		case <-time.After(pipeDrainGracePeriod):
			_ = stdoutPipe.Close()
			_ = stderrPipe.Close()
		}

		now := time.Now().UTC()
		exitCode := 0
		status := protocol.CommandStatusCompleted
		if waitErr != nil {
			if exitErr, ok := errors.AsType[*exec.ExitError](waitErr); ok {
				exitCode = exitErr.ExitCode()
			} else {
				exitCode = -1
			}
			if errors.Is(runCtx.Err(), context.Canceled) {
				status = protocol.CommandStatusKilled
			} else {
				status = protocol.CommandStatusFailed
			}
		}

		mc.mu.Lock()
		if mc.info.Status != protocol.CommandStatusKilled {
			mc.info.Status = status
		}
		mc.info.ExitCode = new(exitCode)
		mc.info.FinishedAt = new(now)
		mc.finished = true
		for ch := range mc.subs {
			close(ch)
			delete(mc.subs, ch)
		}
		close(mc.done)
		mc.mu.Unlock()

		cancel()
	}()

	if req.Detached || !req.Wait {
		return mc.snapshot(), nil
	}

	select {
	case <-mc.done:
		return mc.snapshot(), nil
	case <-ctx.Done():
		_ = pm.Kill(id)
		return mc.snapshot(), ctx.Err()
	}
}

func (pm *ProcessManager) evictOldFinishedLocked() {
	if len(pm.cmds) <= maxRetainedCommands {
		return
	}
	kept := pm.cmdOrder[:0]
	for _, id := range pm.cmdOrder {
		mc, ok := pm.cmds[id]
		if !ok {
			continue
		}
		if len(pm.cmds) > maxRetainedCommands {
			mc.mu.RLock()
			done := mc.finished
			mc.mu.RUnlock()
			if done {
				delete(pm.cmds, id)
				continue
			}
		}
		kept = append(kept, id)
	}
	pm.cmdOrder = kept
}

// Get returns current status and captured output for a command ID.
func (pm *ProcessManager) Get(id string) (protocol.CommandInfo, bool) {
	pm.mu.RLock()
	mc, ok := pm.cmds[id]
	pm.mu.RUnlock()
	if !ok {
		return protocol.CommandInfo{}, false
	}
	return mc.snapshot(), true
}

// Subscribe returns historical log chunks plus a live channel (nil if already finished).
func (pm *ProcessManager) Subscribe(id string) ([]protocol.LogChunk, <-chan protocol.LogChunk, func(), bool) {
	pm.mu.RLock()
	mc, ok := pm.cmds[id]
	pm.mu.RUnlock()
	if !ok {
		return nil, nil, nil, false
	}

	mc.mu.Lock()
	defer mc.mu.Unlock()

	history := slices.Clone(mc.chunks)
	if mc.finished {
		return history, nil, func() {}, true
	}

	ch := make(chan protocol.LogChunk, 64)
	mc.subs[ch] = struct{}{}
	unsub := func() {
		mc.mu.Lock()
		if _, exists := mc.subs[ch]; exists {
			delete(mc.subs, ch)
			close(ch)
		}
		mc.mu.Unlock()
	}
	return history, ch, unsub, true
}

// Kill terminates a running command's entire process group safely (no-op if already finished).
func (pm *ProcessManager) Kill(id string) error {
	pm.mu.RLock()
	mc, ok := pm.cmds[id]
	pm.mu.RUnlock()
	if !ok {
		return fmt.Errorf("command %q not found", id)
	}

	mc.mu.Lock()
	if mc.finished {
		mc.mu.Unlock()
		return nil
	}
	mc.info.Status = protocol.CommandStatusKilled
	pid := mc.pid
	cancel := mc.cancel
	mc.mu.Unlock()

	_ = killProcessGroup(pid, syscall.SIGTERM)
	select {
	case <-mc.done:
		return nil
	case <-time.After(2 * time.Second):
		mc.mu.RLock()
		done := mc.finished
		mc.mu.RUnlock()
		if !done {
			_ = killProcessGroup(pid, syscall.SIGKILL)
		}
		cancel()
		return nil
	}
}

// KillAll terminates every running command (called on /terminate).
func (pm *ProcessManager) KillAll() {
	pm.mu.RLock()
	ids := slices.Collect(maps.Keys(pm.cmds))
	pm.mu.RUnlock()

	for _, id := range ids {
		_ = pm.Kill(id)
	}
}

func streamPipe(r io.Reader, stream string, mc *managedCommand) {
	const maxChunkBytes = 16 * 1024
	reader := bufio.NewReaderSize(r, maxChunkBytes)
	for {
		chunk, err := reader.ReadSlice('\n')
		if len(chunk) > 0 {
			mc.appendChunk(stream, string(chunk))
		}
		if err != nil {
			if errors.Is(err, bufio.ErrBufferFull) {
				continue
			}
			return
		}
	}
}

func buildSanitizedEnv(workspaceDir string, extra map[string]string) []string {
	// Never pass through daemon secrets or AWS STS credentials from airlockd's process env.
	pathVal := cmp.Or(os.Getenv("PATH"), "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
	env := []string{
		"PATH=" + pathVal,
		"HOME=" + workspaceDir,
		"TERM=xterm-256color",
		"LANG=C.UTF-8",
	}
	for k, v := range extra {
		if k == "" || strings.HasPrefix(k, "AIRLOCK_") {
			continue
		}
		env = append(env, k+"="+v)
	}
	return env
}
