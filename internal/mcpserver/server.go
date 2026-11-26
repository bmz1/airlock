package mcpserver

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bmz1/airlock/internal/core"
	"github.com/bmz1/airlock/internal/protocol"
	"github.com/bmz1/airlock/internal/store"
)

const maxMCPOutputChars = 16000

// NewStreamableHandler constructs the Streamable HTTP MCP handler backed by SandboxService.
// Configured with Stateless=true and PropagateRequestCancellation=true per MCP 2026-07-28+.
func NewStreamableHandler(svc *core.SandboxService, logger *slog.Logger) http.Handler {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	server := NewServer(svc)
	return mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server {
			return server
		},
		&mcp.StreamableHTTPOptions{
			Stateless:                    true,
			PropagateRequestCancellation: true,
			Logger:                       logger,
		},
	)
}

// NewServer creates an MCP Server with Airlock's 11 lifecycle, execution, filesystem, git, mount, and snapshot tools.
func NewServer(svc *core.SandboxService) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{
		Name:    "airlock",
		Version: "0.1.0",
	}, nil)

	registerSandboxTools(s, svc)
	return s
}

type createInput struct {
	Name           string               `json:"name,omitempty" jsonschema:"Optional human-readable sandbox name"`
	Image          string               `json:"image,omitempty" jsonschema:"AWS Lambda MicroVM image ARN or alias (optional)"`
	GitURL         string               `json:"git_url,omitempty" jsonschema:"Optional Git repository URL to clone into /workspace"`
	GitRevision    string               `json:"git_revision,omitempty" jsonschema:"Optional Git branch, tag, or revision"`
	SnapshotID     string               `json:"snapshot_id,omitempty" jsonschema:"Optional snapshot ID to fork from"`
	Ports          []int                `json:"ports,omitempty" jsonschema:"Up to 15 TCP ports to expose via preview URLs"`
	Mounts         []protocol.MountSpec `json:"mounts,omitempty" jsonschema:"Optional S3 buckets/prefixes to mount at /mnt/s3/<alias>"`
	IdleTimeoutSec int                  `json:"idle_timeout_sec,omitempty" jsonschema:"Seconds before auto-suspend ($0 compute); default 600"`
}

type listInput struct {
	Status string `json:"status,omitempty" jsonschema:"Optional status filter: running, suspended, archived, terminated"`
}

type listOutput struct {
	Sandboxes []core.SandboxView `json:"sandboxes"`
}

type execInput struct {
	SandboxID  string            `json:"sandbox_id" jsonschema:"Target sandbox ID"`
	Command    string            `json:"command" jsonschema:"Executable to run (e.g. bash, python3, go, npm)"`
	Args       []string          `json:"args,omitempty" jsonschema:"Command arguments"`
	Cwd        string            `json:"cwd,omitempty" jsonschema:"Working directory relative to /workspace"`
	Env        map[string]string `json:"env,omitempty" jsonschema:"Additional environment variables"`
	Detached   bool              `json:"detached,omitempty" jsonschema:"Run in background (for servers/daemons)"`
	TimeoutSec int               `json:"timeout_sec,omitempty" jsonschema:"Execution timeout in seconds (default 300)"`
}

type execManageInput struct {
	SandboxID string `json:"sandbox_id" jsonschema:"Target sandbox ID"`
	CommandID string `json:"command_id" jsonschema:"Command ID returned by sandbox_exec"`
	Action    string `json:"action" jsonschema:"Action to perform: status or kill"`
}

type readFileInput struct {
	SandboxID string `json:"sandbox_id" jsonschema:"Target sandbox ID"`
	Path      string `json:"path" jsonschema:"File path relative to /workspace"`
	StartLine int    `json:"start_line,omitempty" jsonschema:"Optional 1-indexed start line"`
	EndLine   int    `json:"end_line,omitempty" jsonschema:"Optional 1-indexed inclusive end line"`
}

type readFileOutput struct {
	Path      string `json:"path"`
	Content   string `json:"content"`
	Truncated bool   `json:"truncated,omitempty"`
}

type writeFileInput struct {
	SandboxID string                   `json:"sandbox_id" jsonschema:"Target sandbox ID"`
	Cwd       string                   `json:"cwd,omitempty" jsonschema:"Base directory (defaults to /workspace)"`
	Files     []protocol.FileWriteItem `json:"files" jsonschema:"One or more files with path and UTF-8 content"`
}

type writeFileOutput struct {
	FilesWritten int `json:"files_written"`
}

type listFilesInput struct {
	SandboxID string `json:"sandbox_id" jsonschema:"Target sandbox ID"`
	Path      string `json:"path,omitempty" jsonschema:"Directory path (defaults to /workspace)"`
}

type gitInput struct {
	SandboxID string   `json:"sandbox_id" jsonschema:"Target sandbox ID"`
	Action    string   `json:"action" jsonschema:"Git action: clone, status, diff, commit, or push"`
	Dir       string   `json:"dir,omitempty" jsonschema:"Repository directory relative to /workspace"`
	URL       string   `json:"url,omitempty" jsonschema:"Repository URL (for clone)"`
	Revision  string   `json:"revision,omitempty" jsonschema:"Branch or tag (for clone)"`
	Message   string   `json:"message,omitempty" jsonschema:"Commit message (for commit)"`
	Paths     []string `json:"paths,omitempty" jsonschema:"Paths to stage (for commit; empty stages all)"`
	Remote    string   `json:"remote,omitempty" jsonschema:"Remote name (for push; default origin)"`
	Branch    string   `json:"branch,omitempty" jsonschema:"Branch name (for push)"`
}

type gitOutput struct {
	Action string `json:"action"`
	Result any    `json:"result"`
}

type mountS3Input struct {
	SandboxID string `json:"sandbox_id" jsonschema:"Target sandbox ID"`
	Action    string `json:"action" jsonschema:"Mount action: mount, unmount, or list"`
	Alias     string `json:"alias,omitempty" jsonschema:"Mount alias (mounted at /mnt/s3/<alias>)"`
	Bucket    string `json:"bucket,omitempty" jsonschema:"S3 bucket name (for mount)"`
	Prefix    string `json:"prefix,omitempty" jsonschema:"Optional S3 key prefix"`
	Mode      string `json:"mode,omitempty" jsonschema:"Access mode: ro (default) or rw"`
	Region    string `json:"region,omitempty" jsonschema:"Optional AWS region"`
}

type mountS3Output struct {
	Action string `json:"action"`
	Result any    `json:"result"`
}

type snapshotInput struct {
	Action     string `json:"action" jsonschema:"Snapshot action: create, list, or delete"`
	SandboxID  string `json:"sandbox_id,omitempty" jsonschema:"Source sandbox ID (for create)"`
	Name       string `json:"name,omitempty" jsonschema:"Optional snapshot label (for create)"`
	SnapshotID string `json:"snapshot_id,omitempty" jsonschema:"Snapshot ID (for delete)"`
}

type snapshotOutput struct {
	Action string `json:"action"`
	Result any    `json:"result"`
}

type lifecycleInput struct {
	SandboxID string `json:"sandbox_id" jsonschema:"Target sandbox ID"`
	Action    string `json:"action" jsonschema:"Lifecycle action: get, suspend, resume, archive, or terminate"`
}

type lifecycleOutput struct {
	Action  string            `json:"action"`
	Sandbox *core.SandboxView `json:"sandbox,omitempty"`
	Status  string            `json:"status,omitempty"`
}

func registerSandboxTools(s *mcp.Server, svc *core.SandboxService) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "sandbox_create",
		Description: "Create an isolated AWS Lambda MicroVM sandbox with optional Git clone, S3 mounts, snapshot fork, and exposed preview ports.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in createInput) (*mcp.CallToolResult, core.SandboxView, error) {
		req := core.CreateSandboxRequest{
			Name:           in.Name,
			Image:          in.Image,
			Ports:          in.Ports,
			Mounts:         in.Mounts,
			IdleTimeoutSec: in.IdleTimeoutSec,
		}
		if in.SnapshotID != "" {
			req.Source = &protocol.Source{Type: protocol.SourceTypeSnapshot, SnapshotID: in.SnapshotID}
		} else if in.GitURL != "" {
			req.Source = &protocol.Source{Type: protocol.SourceTypeGit, URL: in.GitURL, Revision: in.GitRevision}
		}
		view, err := svc.CreateSandbox(ctx, req)
		return nil, view, err
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "sandbox_list",
		Description: "List sandboxes managed by Airlock, optionally filtered by lifecycle status.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in listInput) (*mcp.CallToolResult, listOutput, error) {
		list, err := svc.ListSandboxes(ctx, store.SandboxStatus(in.Status))
		return nil, listOutput{Sandboxes: list}, err
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "sandbox_exec",
		Description: "Execute a command inside a sandbox (auto-resumes suspended/archived sandboxes). Supports blocking or detached background execution.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in execInput) (*mcp.CallToolResult, protocol.CommandInfo, error) {
		info, err := svc.RunCommand(ctx, in.SandboxID, protocol.ExecRequest{
			Command:    in.Command,
			Args:       in.Args,
			Cwd:        in.Cwd,
			Env:        in.Env,
			Wait:       !in.Detached,
			Detached:   in.Detached,
			TimeoutSec: in.TimeoutSec,
		})
		if err != nil {
			return nil, protocol.CommandInfo{}, err
		}
		info.Stdout, info.Truncated = truncateTail(info.Stdout, maxMCPOutputChars, info.Truncated)
		info.Stderr, info.Truncated = truncateTail(info.Stderr, maxMCPOutputChars, info.Truncated)
		return nil, info, nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "sandbox_exec_manage",
		Description: "Inspect status/output of a detached command or terminate its process group.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in execManageInput) (*mcp.CallToolResult, protocol.CommandInfo, error) {
		switch in.Action {
		case "status":
			info, err := svc.GetCommand(ctx, in.SandboxID, in.CommandID)
			if err != nil {
				return nil, protocol.CommandInfo{}, err
			}
			info.Stdout, info.Truncated = truncateTail(info.Stdout, maxMCPOutputChars, info.Truncated)
			info.Stderr, info.Truncated = truncateTail(info.Stderr, maxMCPOutputChars, info.Truncated)
			return nil, info, nil
		case "kill":
			if err := svc.KillCommand(ctx, in.SandboxID, in.CommandID); err != nil {
				return nil, protocol.CommandInfo{}, err
			}
			info, err := svc.GetCommand(ctx, in.SandboxID, in.CommandID)
			if err != nil {
				return nil, protocol.CommandInfo{ID: in.CommandID, Status: protocol.CommandStatusKilled}, nil
			}
			return nil, info, nil
		default:
			return nil, protocol.CommandInfo{}, fmt.Errorf("unsupported action %q (use status or kill)", in.Action)
		}
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "sandbox_read_file",
		Description: "Read a file (or 1-indexed line range) from a sandbox filesystem.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in readFileInput) (*mcp.CallToolResult, readFileOutput, error) {
		data, err := svc.ReadFile(ctx, in.SandboxID, protocol.FileReadRequest{
			Path:      in.Path,
			StartLine: in.StartLine,
			EndLine:   in.EndLine,
		})
		if err != nil {
			return nil, readFileOutput{}, err
		}
		content, truncated := truncateTail(string(data), maxMCPOutputChars, false)
		return nil, readFileOutput{Path: in.Path, Content: content, Truncated: truncated}, nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "sandbox_write_file",
		Description: "Write one or more UTF-8 files directly into a sandbox workspace.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in writeFileInput) (*mcp.CallToolResult, writeFileOutput, error) {
		n, err := svc.WriteFilesJSON(ctx, in.SandboxID, protocol.FileWriteJSONRequest{
			Cwd:   in.Cwd,
			Files: in.Files,
		})
		return nil, writeFileOutput{FilesWritten: n}, err
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "sandbox_list_files",
		Description: "List files and directories inside a sandbox path.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in listFilesInput) (*mcp.CallToolResult, protocol.FileListResponse, error) {
		res, err := svc.ListDir(ctx, in.SandboxID, in.Path)
		return nil, res, err
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "sandbox_git",
		Description: "Perform structured Git operations (clone, status, diff, commit, push) inside a sandbox.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in gitInput) (*mcp.CallToolResult, gitOutput, error) {
		switch in.Action {
		case "clone":
			p, err := svc.GitClone(ctx, in.SandboxID, protocol.GitCloneRequest{
				URL:      in.URL,
				Dest:     in.Dir,
				Revision: in.Revision,
			})
			return nil, gitOutput{Action: "clone", Result: map[string]string{"path": p}}, err
		case "status":
			st, err := svc.GitStatus(ctx, in.SandboxID, in.Dir)
			return nil, gitOutput{Action: "status", Result: st}, err
		case "diff":
			d, err := svc.GitDiff(ctx, in.SandboxID, in.Dir)
			d, _ = truncateTail(d, maxMCPOutputChars, false)
			return nil, gitOutput{Action: "diff", Result: map[string]string{"diff": d}}, err
		case "commit":
			c, err := svc.GitCommit(ctx, in.SandboxID, protocol.GitCommitRequest{
				Dir:     in.Dir,
				Message: in.Message,
				Paths:   in.Paths,
			})
			return nil, gitOutput{Action: "commit", Result: c}, err
		case "push":
			out, err := svc.GitPush(ctx, in.SandboxID, protocol.GitPushRequest{
				Dir:    in.Dir,
				Remote: in.Remote,
				Branch: in.Branch,
			})
			return nil, gitOutput{Action: "push", Result: map[string]string{"output": out}}, err
		default:
			return nil, gitOutput{}, fmt.Errorf("unsupported git action %q", in.Action)
		}
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "sandbox_mount_s3",
		Description: "Dynamically mount, unmount, or list S3 buckets inside a sandbox using scoped STS credentials.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in mountS3Input) (*mcp.CallToolResult, mountS3Output, error) {
		switch in.Action {
		case "mount":
			info, err := svc.MountS3(ctx, in.SandboxID, protocol.MountSpec{
				Alias:  in.Alias,
				Bucket: in.Bucket,
				Prefix: in.Prefix,
				Mode:   in.Mode,
				Region: in.Region,
			})
			return nil, mountS3Output{Action: "mount", Result: info}, err
		case "unmount":
			err := svc.UnmountS3(ctx, in.SandboxID, in.Alias)
			return nil, mountS3Output{Action: "unmount", Result: "unmounted"}, err
		case "list":
			list, err := svc.ListMounts(ctx, in.SandboxID)
			return nil, mountS3Output{Action: "list", Result: list}, err
		default:
			return nil, mountS3Output{}, fmt.Errorf("unsupported mount action %q", in.Action)
		}
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "sandbox_snapshot",
		Description: "Create, list, or delete S3-backed workspace snapshots for branching or checkpointing sandboxes.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in snapshotInput) (*mcp.CallToolResult, snapshotOutput, error) {
		switch in.Action {
		case "create":
			snap, err := svc.CreateSnapshot(ctx, in.SandboxID, in.Name)
			return nil, snapshotOutput{Action: "create", Result: snap}, err
		case "list":
			snaps, err := svc.ListSnapshots(ctx)
			return nil, snapshotOutput{Action: "list", Result: snaps}, err
		case "delete":
			err := svc.DeleteSnapshot(ctx, in.SnapshotID)
			return nil, snapshotOutput{Action: "delete", Result: "deleted"}, err
		default:
			return nil, snapshotOutput{}, fmt.Errorf("unsupported snapshot action %q", in.Action)
		}
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "sandbox_lifecycle",
		Description: "Inspect, suspend ($0 compute), resume, archive (checkpoint to S3), or terminate a sandbox.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in lifecycleInput) (*mcp.CallToolResult, lifecycleOutput, error) {
		switch in.Action {
		case "get":
			v, err := svc.GetSandbox(ctx, in.SandboxID)
			if err != nil {
				return nil, lifecycleOutput{}, err
			}
			return nil, lifecycleOutput{Action: "get", Sandbox: &v}, nil
		case "suspend":
			v, err := svc.SuspendSandbox(ctx, in.SandboxID)
			if err != nil {
				return nil, lifecycleOutput{}, err
			}
			return nil, lifecycleOutput{Action: "suspend", Sandbox: &v}, nil
		case "resume":
			v, err := svc.ResumeSandbox(ctx, in.SandboxID)
			if err != nil {
				return nil, lifecycleOutput{}, err
			}
			return nil, lifecycleOutput{Action: "resume", Sandbox: &v}, nil
		case "archive":
			v, err := svc.ArchiveSandbox(ctx, in.SandboxID)
			if err != nil {
				return nil, lifecycleOutput{}, err
			}
			return nil, lifecycleOutput{Action: "archive", Sandbox: &v}, nil
		case "terminate":
			if err := svc.TerminateSandbox(ctx, in.SandboxID); err != nil {
				return nil, lifecycleOutput{}, err
			}
			return nil, lifecycleOutput{Action: "terminate", Status: "terminated"}, nil
		default:
			return nil, lifecycleOutput{}, fmt.Errorf("unsupported lifecycle action %q", in.Action)
		}
	})
}

// truncateTail bounds output to maxBytes without splitting multi-byte UTF-8 runes.
func truncateTail(s string, maxBytes int, alreadyTruncated bool) (string, bool) {
	if len(s) <= maxBytes {
		return s, alreadyTruncated
	}
	start := len(s) - maxBytes
	for start < len(s) && !utf8.RuneStart(s[start]) {
		start++
	}
	return "...[truncated]...\n" + s[start:], true
}
