package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

var cliHTTPClient = &http.Client{Timeout: 5 * time.Minute}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	baseURL := strings.TrimRight(cmp.Or(os.Getenv("AIRLOCK_URL"), "http://127.0.0.1:8088"), "/")
	apiKey := os.Getenv("AIRLOCK_API_KEY")

	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}

	sub := os.Args[1]
	args := os.Args[2:]

	var err error
	switch sub {
	case "create":
		err = cmdCreate(ctx, baseURL, apiKey, args)
	case "list":
		err = doAndPrint(ctx, http.MethodGet, baseURL+"/v2/sandboxes", apiKey, nil)
	case "exec":
		err = cmdExec(ctx, baseURL, apiKey, args)
	case "suspend":
		err = cmdSimplePost(ctx, baseURL, apiKey, args, "suspend")
	case "resume":
		err = cmdSimplePost(ctx, baseURL, apiKey, args, "resume")
	case "archive":
		err = cmdSimplePost(ctx, baseURL, apiKey, args, "archive")
	case "snapshot":
		err = cmdSimplePost(ctx, baseURL, apiKey, args, "snapshot")
	case "terminate":
		if len(args) < 1 {
			err = fmt.Errorf("usage: airlock terminate <sandboxId>")
		} else {
			err = doAndPrint(ctx, http.MethodDelete, baseURL+"/v2/sandboxes/"+url.PathEscape(args[0]), apiKey, nil)
		}
	default:
		usage()
		os.Exit(1)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func cmdCreate(ctx context.Context, baseURL, apiKey string, args []string) error {
	fs := flag.NewFlagSet("create", flag.ExitOnError)
	name := fs.String("name", "", "sandbox name")
	image := fs.String("image", "", "microvm image ARN or alias")
	gitURL := fs.String("git", "", "git repository URL to clone")
	revision := fs.String("revision", "", "git branch or tag")
	snapshotID := fs.String("snapshot", "", "snapshot ID to fork from")
	_ = fs.Parse(args)

	payload := map[string]any{
		"name":  *name,
		"image": *image,
	}
	if *snapshotID != "" {
		payload["source"] = map[string]any{"type": "snapshot", "snapshotId": *snapshotID}
	} else if *gitURL != "" {
		payload["source"] = map[string]any{"type": "git", "url": *gitURL, "revision": *revision}
	}
	return doAndPrint(ctx, http.MethodPost, baseURL+"/v2/sandboxes", apiKey, payload)
}

func cmdExec(ctx context.Context, baseURL, apiKey string, args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: airlock exec <sandboxId> <command> [args...]")
	}
	payload := map[string]any{
		"command": args[1],
		"args":    args[2:],
		"wait":    true,
	}
	return doAndPrint(ctx, http.MethodPost, baseURL+"/v2/sandboxes/"+url.PathEscape(args[0])+"/cmd", apiKey, payload)
}

func cmdSimplePost(ctx context.Context, baseURL, apiKey string, args []string, action string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: airlock %s <sandboxId>", action)
	}
	return doAndPrint(ctx, http.MethodPost, baseURL+"/v2/sandboxes/"+url.PathEscape(args[0])+"/"+action, apiKey, map[string]any{})
}

func doAndPrint(ctx context.Context, method, endpoint, apiKey string, body any) error {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, r)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	resp, err := cliHTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	var pretty bytes.Buffer
	if json.Indent(&pretty, raw, "", "  ") == nil {
		fmt.Println(pretty.String())
	} else {
		fmt.Println(strings.TrimSpace(string(raw)))
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("http %d", resp.StatusCode)
	}
	return nil
}

func usage() {
	fmt.Fprintf(os.Stderr, `Airlock CLI — Manage AWS Lambda MicroVM sandboxes

Usage:
  airlock create [--name NAME] [--image ARN] [--git URL] [--revision REV] [--snapshot ID]
  airlock list
  airlock exec <sandboxId> <command> [args...]
  airlock suspend <sandboxId>
  airlock resume <sandboxId>
  airlock archive <sandboxId>
  airlock snapshot <sandboxId>
  airlock terminate <sandboxId>

Env:
  AIRLOCK_URL     Control plane URL (default: http://127.0.0.1:8088)
  AIRLOCK_API_KEY Optional Bearer API key
`)
}
