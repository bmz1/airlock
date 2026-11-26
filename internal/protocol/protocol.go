package protocol

import "time"

// HeaderDaemonSecret authenticates Control Plane -> airlockd calls inside the MicroVM.
const HeaderDaemonSecret = "X-Airlock-Secret"

// SourceType specifies how a sandbox workspace is initialized.
type SourceType string

const (
	SourceTypeGit      SourceType = "git"
	SourceTypeTarball  SourceType = "tarball"
	SourceTypeSnapshot SourceType = "snapshot"
)

// Source defines the initial workspace content for a sandbox.
type Source struct {
	Type       SourceType `json:"type"`
	URL        string     `json:"url,omitempty"`
	Revision   string     `json:"revision,omitempty"`
	Depth      int        `json:"depth,omitempty"`
	Username   string     `json:"username,omitempty"`
	Password   string     `json:"password,omitempty"`
	SnapshotID string     `json:"snapshotId,omitempty"`
}

// MountSpec describes an S3 bucket/prefix mount attached to a sandbox.
type MountSpec struct {
	Alias  string `json:"alias"`
	Bucket string `json:"bucket"`
	Prefix string `json:"prefix,omitempty"`
	Path   string `json:"path,omitempty"` // Must reside under /mnt/s3/<alias>
	Mode   string `json:"mode,omitempty"` // "ro" (default) or "rw"
	Region string `json:"region,omitempty"`
}

// STSCredentials holds temporary AWS credentials scoped to a single S3 mount.
type STSCredentials struct {
	AccessKeyID     string    `json:"accessKeyId"`
	SecretAccessKey string    `json:"secretAccessKey"`
	SessionToken    string    `json:"sessionToken"`
	Expiration      time.Time `json:"expiration,omitzero"`
}

// MountWithCreds pairs a mount specification with scoped temporary credentials.
type MountWithCreds struct {
	Spec        MountSpec      `json:"spec"`
	Credentials STSCredentials `json:"credentials"`
}

// RunHookPayload is sent by AWS Lambda MicroVMs to /aws/lambda-microvms/runtime/v1/run.
type RunHookPayload struct {
	SandboxID    string           `json:"sandboxId"`
	DaemonSecret string           `json:"daemonSecret"`
	Mounts       []MountWithCreds `json:"mounts,omitempty"`
}

// ExecRequest runs a command inside the MicroVM.
type ExecRequest struct {
	Command    string            `json:"command"`
	Args       []string          `json:"args,omitempty"`
	Cwd        string            `json:"cwd,omitempty"`
	Env        map[string]string `json:"env,omitempty"`
	Wait       bool              `json:"wait,omitempty"`
	Detached   bool              `json:"detached,omitempty"`
	TimeoutSec int               `json:"timeoutSec,omitempty"`
}

// CommandStatus represents the lifecycle state of a command execution.
type CommandStatus string

const (
	CommandStatusRunning   CommandStatus = "running"
	CommandStatusCompleted CommandStatus = "completed"
	CommandStatusFailed    CommandStatus = "failed"
	CommandStatusKilled    CommandStatus = "killed"
)

// CommandInfo describes a running or completed command inside a sandbox.
type CommandInfo struct {
	ID         string        `json:"id"`
	Command    string        `json:"command"`
	Args       []string      `json:"args,omitempty"`
	Cwd        string        `json:"cwd"`
	Status     CommandStatus `json:"status"`
	ExitCode   *int          `json:"exitCode,omitempty"`
	Stdout     string        `json:"stdout,omitempty"`
	Stderr     string        `json:"stderr,omitempty"`
	Truncated  bool          `json:"truncated,omitempty"`
	StartedAt  time.Time     `json:"startedAt"`
	FinishedAt *time.Time    `json:"finishedAt,omitempty"`
}

// LogChunk is one line of NDJSON streamed from /cmd/{id}/logs.
type LogChunk struct {
	Stream    string    `json:"stream"` // "stdout" or "stderr"
	Data      string    `json:"data"`
	Timestamp time.Time `json:"timestamp"`
}

// FileReadRequest requests bytes or a line slice of a file inside the sandbox.
type FileReadRequest struct {
	Path      string `json:"path"`
	Cwd       string `json:"cwd,omitempty"`
	StartLine int    `json:"startLine,omitempty"`
	EndLine   int    `json:"endLine,omitempty"`
}

// FileWriteItem represents one UTF-8 file in a JSON batch write.
type FileWriteItem struct {
	Path    string `json:"path"`
	Content string `json:"content"`
	Mode    uint32 `json:"mode,omitempty"`
}

// FileWriteJSONRequest writes one or more files without requiring a tarball.
type FileWriteJSONRequest struct {
	Cwd   string          `json:"cwd,omitempty"`
	Files []FileWriteItem `json:"files"`
}

// MkdirRequest creates a directory inside the sandbox.
type MkdirRequest struct {
	Path string `json:"path"`
	Cwd  string `json:"cwd,omitempty"`
}

// FileEntry describes a file or directory returned by fs/list.
type FileEntry struct {
	Name  string    `json:"name"`
	Path  string    `json:"path"`
	IsDir bool      `json:"isDir"`
	Size  int64     `json:"size"`
	Mode  string    `json:"mode"`
	MTime time.Time `json:"mtime,omitzero"`
}

// FileListResponse is returned by fs/list.
type FileListResponse struct {
	Path    string      `json:"path"`
	Entries []FileEntry `json:"entries"`
}

// GitCloneRequest clones a repository inside the sandbox.
type GitCloneRequest struct {
	URL         string `json:"url"`
	Dest        string `json:"dest,omitempty"`
	Revision    string `json:"revision,omitempty"`
	Depth       int    `json:"depth,omitempty"`
	FullHistory bool   `json:"fullHistory,omitempty"`
	Username    string `json:"username,omitempty"`
	Password    string `json:"password,omitempty"`
}

// GitStatusResponse summarizes git status in a sandbox directory.
type GitStatusResponse struct {
	Branch    string   `json:"branch"`
	Head      string   `json:"head"`
	Clean     bool     `json:"clean"`
	Modified  []string `json:"modified,omitempty"`
	Added     []string `json:"added,omitempty"`
	Deleted   []string `json:"deleted,omitempty"`
	Renamed   []string `json:"renamed,omitempty"`
	Unmerged  []string `json:"unmerged,omitempty"`
	Untracked []string `json:"untracked,omitempty"`
}

// GitCommitRequest stages and commits files in the sandbox repo.
type GitCommitRequest struct {
	Dir         string   `json:"dir,omitempty"`
	Message     string   `json:"message"`
	Paths       []string `json:"paths,omitempty"` // Empty => stage all (-A)
	AuthorName  string   `json:"authorName,omitempty"`
	AuthorEmail string   `json:"authorEmail,omitempty"`
}

// GitCommitResponse returns the created commit hash.
type GitCommitResponse struct {
	CommitSHA string `json:"commitSha"`
	Output    string `json:"output"`
}

// GitPushRequest pushes commits using ephemeral credentials.
type GitPushRequest struct {
	Dir      string `json:"dir,omitempty"`
	Remote   string `json:"remote,omitempty"`
	Branch   string `json:"branch,omitempty"`
	Force    bool   `json:"force,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

// MountInfo describes an active S3 mount inside the MicroVM.
type MountInfo struct {
	Alias     string    `json:"alias"`
	Bucket    string    `json:"bucket"`
	Prefix    string    `json:"prefix,omitempty"`
	Path      string    `json:"path"`
	Mode      string    `json:"mode"`
	MountedAt time.Time `json:"mountedAt,omitzero"`
}

// SnapshotTransferRequest instructs airlockd to upload or restore /workspace via a presigned URL.
type SnapshotTransferRequest struct {
	PresignedURL string `json:"presignedUrl"`
	Subpath      string `json:"subpath,omitempty"`
}

// SnapshotTransferResponse reports bytes transferred during snapshot upload/restore.
type SnapshotTransferResponse struct {
	Bytes int64 `json:"bytes"`
}
