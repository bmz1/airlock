package guest

import (
	"archive/tar"
	"context"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/klauspost/compress/zstd"
)

// SnapshotManager streams /workspace snapshots to/from S3 using presigned URLs (zstd-compressed tar).
type SnapshotManager struct {
	fsMgr      *FSManager
	httpClient *http.Client
}

// NewSnapshotManager constructs a SnapshotManager confined to fsMgr.root.
func NewSnapshotManager(fsMgr *FSManager) *SnapshotManager {
	tr := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		IdleConnTimeout:       60 * time.Second,
	}
	return &SnapshotManager{
		fsMgr:      fsMgr,
		httpClient: &http.Client{Transport: tr},
	}
}

// Upload archives workspaceDir (or confined subpath) strictly via os.Root to a temp file
// and streams it to presignedURL.
func (s *SnapshotManager) Upload(ctx context.Context, presignedURL, subpath string) (int64, error) {
	subRel, err := resolveRelPath(s.fsMgr.workspaceDir, "", subpath)
	if err != nil {
		return 0, fmt.Errorf("invalid snapshot subpath: %w", err)
	}

	targetRoot := s.fsMgr.root
	if subRel != "." {
		sub, err := s.fsMgr.root.OpenRoot(subRel)
		if err != nil {
			return 0, fmt.Errorf("open snapshot subpath: %w", err)
		}
		defer sub.Close()
		targetRoot = sub
	}

	tmp, err := os.CreateTemp("", "airlock-snapshot-*.tar.zst")
	if err != nil {
		return 0, fmt.Errorf("create temp snapshot archive: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}()

	if err := writeTarZstdFromRoot(tmp, targetRoot); err != nil {
		return 0, fmt.Errorf("archive workspace: %w", err)
	}
	info, err := tmp.Stat()
	if err != nil {
		return 0, err
	}
	size := info.Size()
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, presignedURL, tmp)
	if err != nil {
		return 0, err
	}
	req.ContentLength = size
	req.Header.Set("Content-Type", "application/zstd")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return 0, fmt.Errorf("upload snapshot: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return 0, fmt.Errorf("upload snapshot failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return size, nil
}

// Restore downloads a tar.zst archive from presignedURL and extracts it into workspaceDir via os.Root.
func (s *SnapshotManager) Restore(ctx context.Context, presignedURL, subpath string) (int64, error) {
	subRel, err := resolveRelPath(s.fsMgr.workspaceDir, "", subpath)
	if err != nil {
		return 0, fmt.Errorf("invalid restore subpath: %w", err)
	}

	targetRoot := s.fsMgr.root
	if subRel != "." {
		if err := s.fsMgr.MkdirAll(subRel, 0o755); err != nil {
			return 0, err
		}
		sub, err := s.fsMgr.root.OpenRoot(subRel)
		if err != nil {
			return 0, err
		}
		defer sub.Close()
		targetRoot = sub
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, presignedURL, nil)
	if err != nil {
		return 0, err
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return 0, fmt.Errorf("download snapshot: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return 0, fmt.Errorf("download snapshot failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	cr := &countingReader{r: resp.Body}
	dec, err := zstd.NewReader(cr)
	if err != nil {
		return 0, fmt.Errorf("zstd decoder: %w", err)
	}

	// Cap total decompressed bytes before tar.NewReader to prevent PAX header OOM bombs.
	limited := &io.LimitedReader{R: dec, N: maxTarDecompressedBytes + 1}
	_, extractErr := extractTarToRoot(
		tar.NewReader(limited),
		targetRoot,
		s.fsMgr.chownFiles,
		s.fsMgr.sandboxUID,
		s.fsMgr.sandboxGID,
	)
	dec.Close()
	if extractErr != nil {
		return cr.n.Load(), fmt.Errorf("extract snapshot: %w", extractErr)
	}
	if limited.N <= 0 {
		return cr.n.Load(), fmt.Errorf("extract snapshot: archive exceeds max decompressed size (%d bytes)", maxTarDecompressedBytes)
	}
	return cr.n.Load(), nil
}

type countingReader struct {
	r io.Reader
	n atomic.Int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
}

// limitedWriter fails once more than limit uncompressed tar bytes are written,
// guaranteeing any uploaded snapshot fits within Restore's maxTarDecompressedBytes budget.
type limitedWriter struct {
	w     io.Writer
	limit int64
	n     int64
}

func (lw *limitedWriter) Write(p []byte) (int, error) {
	if lw.n+int64(len(p)) > lw.limit {
		return 0, fmt.Errorf("snapshot tar stream exceeds max decompressed size (%d bytes)", lw.limit)
	}
	n, err := lw.w.Write(p)
	lw.n += int64(n)
	return n, err
}

// writeTarZstdFromRoot walks and reads exclusively through targetRoot (*os.Root) so
// intermediate symlinks cannot traverse outside the confined workspace directory.
// External symlinks (e.g. Python .venv/bin/python -> /usr/bin/python3) are safely skipped
// rather than failing the snapshot, and total archived entries/bytes match Restore's limits.
func writeTarZstdFromRoot(w io.Writer, targetRoot *os.Root) error {
	zw, err := zstd.NewWriter(w)
	if err != nil {
		return err
	}
	tw := tar.NewWriter(&limitedWriter{w: zw, limit: maxTarDecompressedBytes})

	var (
		entries    int
		totalBytes int64
	)

	walkErr := fs.WalkDir(targetRoot.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}

		info, err := targetRoot.Lstat(rel)
		if err != nil {
			return err
		}

		var link string
		if info.Mode()&os.ModeSymlink != 0 {
			link, err = targetRoot.Readlink(rel)
			if err != nil {
				return err
			}
			// Skip symlinks whose targets are absolute or escape the workspace root.
			if filepath.IsAbs(link) {
				return nil
			}
			resolved := filepath.Clean(filepath.Join(filepath.Dir(rel), link))
			if resolved == ".." || strings.HasPrefix(resolved, ".."+string(filepath.Separator)) {
				return nil
			}
		} else if !info.Mode().IsRegular() && !info.IsDir() {
			// Skip FIFOs, sockets, and device nodes.
			return nil
		}

		entries++
		if entries > maxTarEntries {
			return fmt.Errorf("workspace exceeds snapshot entry limit (%d)", maxTarEntries)
		}
		if info.Mode().IsRegular() {
			if info.Size() > maxTarFileBytes {
				return fmt.Errorf("file %q exceeds max snapshot file size (%d bytes)", rel, maxTarFileBytes)
			}
			if totalBytes+info.Size() > maxTarTotalBytes {
				return fmt.Errorf("workspace exceeds max snapshot size (%d bytes)", maxTarTotalBytes)
			}
		}

		hdr, err := tar.FileInfoHeader(info, link)
		if err != nil {
			return err
		}
		hdr.Name = filepath.ToSlash(rel)
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if info.Mode().IsRegular() {
			// Open with O_NONBLOCK and re-verify IsRegular() on the fd to prevent FIFO TOCTOU hangs.
			f, err := targetRoot.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
			if err != nil {
				return err
			}
			fdInfo, statErr := f.Stat()
			if statErr != nil || !fdInfo.Mode().IsRegular() {
				f.Close()
				return fmt.Errorf("file %q changed type during snapshot", rel)
			}
			n, copyErr := io.Copy(tw, io.LimitReader(f, info.Size()))
			f.Close()
			if copyErr != nil {
				return copyErr
			}
			totalBytes += n
		}
		return nil
	})
	if walkErr != nil {
		_ = tw.Close()
		_ = zw.Close()
		return walkErr
	}
	if err := tw.Close(); err != nil {
		_ = zw.Close()
		return err
	}
	return zw.Close()
}
