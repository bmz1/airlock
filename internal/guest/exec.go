package guest

import (
	"bufio"
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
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
	maxRetainedChunkBytes = 4 * 1024 * 1024 // 4 MiB total retained chunk history per command
	maxRetainedChunks     = 4096            // Bounded log chunk ring buffer
	maxRetainedCommands   = 500             // Evict oldest finished commands beyond this limit
	pipeDrainGracePeriod  = 500 * time.Millisecond
)

type managedCommand struct {
	mu          sync.RWMutex
	info        protocol.CommandInfo
	stdout      strings.Builder
	stderr      strings.Builder
	pid         int
	cancel      context.CancelFunc
	finished    bool
	done        chan struct{}
	chunks      []protocol.LogChunk
	chunksBytes int
	subs        map[chan protocol.LogChunk]struct{}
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
		for _, old := range m.chunks[:drop] {
			m.chunksBytes -= len(old.Data)
		}
		m.chunks = append(m.chunks[:0], m.chunks[drop:]...)
		m.info.Truncated = true
	}
	for len(m.chunks) > 0 && m.chunksBytes+len(data) > maxRetainedChunkBytes {
		m.chunksBytes -= len(m.chunks[0].Data)
		m.chunks = m.chunks[1:]
		m.info.Truncated = true
	}
	if len(data) <= maxRetainedChunkBytes {
		m.chunks = append(m.chunks, chunk)
		m.chunksBytes += len(data)
	} else {
		m.info.Truncated = true
	}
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
	stopped  bool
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

	env := buildSanitizedEnv(pm.workspaceDir, req.Env)
	cmd, err := prepareUserCommand(runCtx, pm.sandboxUser, cwd, env, req.Command, req.Args...)
	if err != nil {
		cancel()
		return protocol.CommandInfo{}, err
	}
	cmd.Cancel = func() error {
		err := killProcessGroup(cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}

	// Use explicit os.Pipe pairs instead of cmd.StdoutPipe/StderrPipe so cmd.Wait()
	// never races with streamPipe reading buffered bytes or closes read ends prematurely.
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		cancel()
		return protocol.CommandInfo{}, fmt.Errorf("stdout pipe: %w", err)
	}
	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		cancel()
		return protocol.CommandInfo{}, fmt.Errorf("stderr pipe: %w", err)
	}
	cmd.Stdout = stdoutW
	cmd.Stderr = stderrW

	pm.mu.Lock()
	var startErr error
	if pm.stopped {
		startErr = errors.New("process manager is shutting down")
	} else {
		startErr = cmd.Start()
	}
	if startErr != nil {
		pm.mu.Unlock()
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		_ = stderrR.Close()
		_ = stderrW.Close()
		cancel()
		return protocol.CommandInfo{}, fmt.Errorf("start command: %w", startErr)
	}
	// Close write ends in the parent so read ends hit EOF when the child (and any children) exit.
	_ = stdoutW.Close()
	_ = stderrW.Close()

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

	pm.cmds[id] = mc
	pm.cmdOrder = append(pm.cmdOrder, id)
	pm.evictOldFinishedLocked()
	pm.mu.Unlock()

	var ioWG sync.WaitGroup
	ioWG.Go(func() { streamPipe(stdoutR, "stdout", mc) })
	ioWG.Go(func() { streamPipe(stderrR, "stderr", mc) })

	go func() {
		// Wait for the child process first so a grandchild inheriting stdout/stderr
		// cannot block reaping indefinitely.
		waitErr := cmd.Wait()
		// The leader may have exited while other members still hold resources.
		_ = killProcessGroup(cmd.Process.Pid, syscall.SIGKILL)

		ioDone := make(chan struct{})
		go func() {
			ioWG.Wait()
			close(ioDone)
		}()
		select {
		case <-ioDone:
		case <-time.After(pipeDrainGracePeriod):
		}
		_ = stdoutR.Close()
		_ = stderrR.Close()
		<-ioDone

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

// KillAll terminates every running command in parallel (called on /terminate and shutdown).
func (pm *ProcessManager) KillAll() {
	pm.mu.Lock()
	pm.stopped = true
	cmds := make([]*managedCommand, 0, len(pm.cmds))
	for _, mc := range pm.cmds {
		cmds = append(cmds, mc)
	}
	pm.mu.Unlock()

	var running []*managedCommand
	for _, mc := range cmds {
		mc.mu.Lock()
		if !mc.finished {
			mc.info.Status = protocol.CommandStatusKilled
			running = append(running, mc)
		}
		mc.mu.Unlock()
	}
	if len(running) == 0 {
		return
	}

	for _, mc := range running {
		_ = killProcessGroup(mc.pid, syscall.SIGTERM)
	}

	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	for _, mc := range running {
		select {
		case <-mc.done:
		case <-deadline.C:
			var stragglers []*managedCommand
			for _, rem := range running {
				rem.mu.RLock()
				done := rem.finished
				rem.mu.RUnlock()
				if !done {
					_ = killProcessGroup(rem.pid, syscall.SIGKILL)
					rem.cancel()
					stragglers = append(stragglers, rem)
				}
			}
			// Briefly await SIGKILL exit so subsequent UnmountAll doesn't race on open fds.
			killWait := time.NewTimer(1 * time.Second)
			defer killWait.Stop()
			for _, rem := range stragglers {
				select {
				case <-rem.done:
				case <-killWait.C:
					return
				}
			}
			return
		}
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
		if k == "" || strings.HasPrefix(k, "AIRLOCK_") || strings.ContainsAny(k, "=\x00") || strings.ContainsRune(v, '\x00') {
			continue
		}
		env = append(env, k+"="+v)
	}
	return env
}
