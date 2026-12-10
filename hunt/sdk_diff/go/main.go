// Go side of the SDK differential: runs the scenarios of hunt/sdk_diff.py
// through the Go SDK's public API and prints one normalized JSON object per
// scenario. Env: OSB_DOMAIN, OSB_API_KEY, OSB_IMAGE.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	osb "github.com/alibaba/OpenSandbox/sdks/sandbox/go"
)

type out map[string]any

func emit(name string, o out) {
	o["s"] = name
	b, _ := json.Marshal(o)
	fmt.Println(string(b))
}

func errInfo(err error) any {
	if err == nil {
		return nil
	}
	var api *osb.APIError
	if errors.As(err, &api) {
		return out{"status": api.StatusCode, "code": api.Response.Code, "message": api.Response.Message != ""}
	}
	return out{"status": nil, "code": fmt.Sprintf("%T", err), "message": err.Error() != ""}
}

func execOut(ex *osb.Execution, err error) out {
	o := out{"err": errInfo(err)}
	if ex == nil {
		return o
	}
	var so, se strings.Builder
	for _, m := range ex.Stdout {
		so.WriteString(m.Text)
	}
	for _, m := range ex.Stderr {
		se.WriteString(m.Text)
	}
	o["stdout"], o["stderr"] = so.String(), se.String()
	if ex.ExitCode != nil {
		o["exit"] = *ex.ExitCode
	}
	if ex.Error != nil {
		o["error_name"] = ex.Error.Name
	}
	return o
}

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	cfg := osb.ConnectionConfig{Domain: os.Getenv("OSB_DOMAIN"), Protocol: "http", APIKey: os.Getenv("OSB_API_KEY")}
	image := os.Getenv("OSB_IMAGE")
	timeout := 600

	// invalid create (timeout below the minimum)
	bad := 1
	_, err := osb.CreateSandbox(ctx, cfg, osb.SandboxCreateOptions{Image: image, TimeoutSeconds: &bad, SkipHealthCheck: true})
	emit("create_invalid_timeout", out{"err": errInfo(err)})

	sb, err := osb.CreateSandbox(ctx, cfg, osb.SandboxCreateOptions{
		Image: image, Entrypoint: []string{"sh", "-c", "sleep 3600"}, TimeoutSeconds: &timeout,
		Metadata: map[string]string{"hunt": "sdkdiff", "lang": "go"},
		Env:      map[string]string{"HUNT_ENV": "a b=c"},
	})
	emit("create", out{"err": errInfo(err)})
	if err != nil {
		return
	}
	defer sb.Kill(context.Background())

	info, err := sb.GetInfo(ctx)
	o := out{"err": errInfo(err)}
	if info != nil {
		o["state"], o["meta_hunt"] = info.Status.State, info.Metadata["hunt"]
	}
	emit("get_info", o)

	ex, err := sb.RunCommand(ctx, `printf 'a\nb\r\nc'; printf 'e1\n' >&2; exit 3`, nil)
	emit("run_exit3", execOut(ex, err))
	ex, err = sb.RunCommand(ctx, `echo "$HUNT_ENV"; printf 'x%.0s' $(seq 1 70000) | wc -c`, nil)
	emit("run_env_and_count", execOut(ex, err))
	ex, err = sb.RunCommandWithOpts(ctx, osb.RunCommandRequest{Command: "sleep 5; echo late", Timeout: 1000}, nil)
	emit("run_timeout", execOut(ex, err))
	ex, err = sb.RunCommandWithOpts(ctx, osb.RunCommandRequest{Command: "pwd", Cwd: "/does/not/exist"}, nil)
	emit("run_bad_cwd", execOut(ex, err))
	ex, err = sb.RunCommandWithOpts(ctx, osb.RunCommandRequest{Command: `echo "$A|$B"`, Envs: map[string]string{"A": "1 2", "B": "$HOME"}}, nil)
	emit("run_envs", execOut(ex, err))

	payload := make([]byte, 0, 300)
	for i := 0; i < 256; i++ {
		payload = append(payload, byte(i))
	}
	payload = append(payload, []byte("ünï\r\n")...)
	sum := sha256.Sum256(payload)
	path := "/tmp/sdkdiff dir/ä x.bin"
	err = sb.UploadFile(ctx, bytes.NewReader(payload), osb.UploadFileOptions{FileName: "ä x.bin", Metadata: osb.FileMetadata{Path: path, Mode: 600}})
	o = out{"upload_err": errInfo(err)}
	if rc, derr := sb.DownloadFile(ctx, path, ""); derr == nil {
		got, _ := io.ReadAll(rc)
		rc.Close()
		gs := sha256.Sum256(got)
		o["roundtrip"] = hex.EncodeToString(gs[:]) == hex.EncodeToString(sum[:])
		o["len"] = len(got)
	} else {
		o["download_err"] = errInfo(derr)
	}
	ex, _ = sb.RunCommand(ctx, fmt.Sprintf("stat -c %%a '%s'", path), nil)
	o["mode"] = strings.TrimSpace(execOut(ex, nil)["stdout"].(string))
	emit("file_roundtrip", o)

	rc, err := sb.DownloadFile(ctx, "/tmp/definitely-missing", "")
	if rc != nil {
		rc.Close()
	}
	emit("download_missing", out{"err": errInfo(err)})

	_, err = sb.Renew(ctx, 1200*time.Second)
	emit("renew", out{"err": errInfo(err)})

	_, err = osb.ConnectSandbox(ctx, cfg, "00000000-0000-0000-0000-000000000000", osb.ReadyOptions{Timeout: 5 * time.Second})
	emit("connect_missing", out{"err": errInfo(err)})

	err = sb.Kill(ctx)
	emit("kill", out{"err": errInfo(err)})
	_, err = sb.GetInfo(ctx)
	emit("get_after_kill", out{"err": errInfo(err)})
}
