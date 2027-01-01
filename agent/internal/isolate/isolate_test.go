package isolate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/soft1ne/appguardian/agent/internal/policy"
)

func TestMain(m *testing.M) {
	Main(map[string]Role{
		"echo": func(_ context.Context, request json.RawMessage, in io.Reader, out io.Writer) (any, error) {
			n, err := io.Copy(out, in)
			return map[string]any{"request": request, "bytes": n, "env": os.Environ(), "args": os.Args}, err
		},
		"memory": func(context.Context, json.RawMessage, io.Reader, io.Writer) (any, error) {
			var keep [][]byte
			for range 2048 {
				keep = append(keep, bytes.Repeat([]byte{1}, 1<<20))
			}
			return len(keep), nil
		},
		"cpu": func(context.Context, json.RawMessage, io.Reader, io.Writer) (any, error) {
			for { //nolint:staticcheck // boucle hostile volontaire
			}
		},
		"file": func(_ context.Context, request json.RawMessage, _ io.Reader, _ io.Writer) (any, error) {
			var path string
			_ = json.Unmarshal(request, &path)
			return nil, os.WriteFile(path, make([]byte, 2<<20), 0o600)
		},
		"panic": func(context.Context, json.RawMessage, io.Reader, io.Writer) (any, error) { panic("SYNTHETIC-canary") },
		"crash": func(context.Context, json.RawMessage, io.Reader, io.Writer) (any, error) {
			// En-tête relevé lors d'un manque de mémoire réel sous Go 1.27.5.
			_, _ = io.WriteString(os.Stderr, "SIGSEGV: segmentation violation\nPC=0x436cdc m=3 sigcode=1 addr=0x0\n\ngoroutine 0 gp=0x2781329c70e0 m=3 mp=0x2781329fb008 [idle]:\nruntime.(*spanQueue).tryDrain(0x400?, 0x0?, 0x0?)\n")
			os.Exit(2)
			return nil, nil
		},
		"nil": func(_ context.Context, request json.RawMessage, _ io.Reader, _ io.Writer) (any, error) {
			var l *Limits
			_ = json.Unmarshal(request, &l)
			return l.Memory, nil
		},
		"sleep": func(context.Context, json.RawMessage, io.Reader, io.Writer) (any, error) {
			time.Sleep(time.Hour)
			return nil, nil
		},
		"refuse": func(context.Context, json.RawMessage, io.Reader, io.Writer) (any, error) {
			return nil, &policy.Error{Code: "UPSTREAM_429", Detail: "limite", Retryable: true}
		},
		"leak": func(context.Context, json.RawMessage, io.Reader, io.Writer) (any, error) {
			return nil, errors.New("SYNTHETIC-canary")
		},
	})
	os.Exit(m.Run())
}

var normal = Limits{Memory: 512 << 20, FileBytes: 1 << 20, CPUSeconds: 30}

func TestHostileWorkOnlyEndsItself(t *testing.T) {
	dir := t.TempDir()
	// Une mission voisine, commencée avant, doit aboutir.
	neighbour := make(chan error, 1)
	in, feed := io.Pipe()
	var out bytes.Buffer
	go func() {
		var report any
		neighbour <- Run(context.Background(), "echo", normal, nil, in, &out, &report)
	}()
	for role, c := range map[string]struct {
		limits  Limits
		request any
		code    string
	}{
		"memory": {normal, nil, "LIMIT_EXCEEDED"},
		"cpu":    {Limits{normal.Memory, normal.FileBytes, 1}, nil, "LIMIT_EXCEEDED"},
		"file":   {normal, filepath.Join(dir, "x"), "LIMIT_EXCEEDED"},
		"panic":  {normal, nil, "INVALID_INPUT"},
		"crash":  {normal, nil, "LIMIT_EXCEEDED"},
		"nil":    {normal, nil, "INVALID_INPUT"}, // témoin : une erreur de notre code n'est pas un dépassement
		"leak":   {normal, nil, "INVALID_INPUT"},
		"refuse": {normal, nil, "UPSTREAM_429"},
		"autre":  {normal, nil, "INVALID_INPUT"},
	} {
		if role == "memory" && raceDetector {
			continue // le détecteur de courses réserve sa propre mémoire ; joué sans lui par « make test-agent »
		}
		var report any
		err := Run(context.Background(), role, c.limits, c.request, nil, io.Discard, &report)
		var e *policy.Error
		if !errors.As(err, &e) || e.Code != c.code || e.Retryable != (c.code == "UPSTREAM_429") {
			t.Errorf("%s : %v", role, err)
		}
		if err != nil && strings.Contains(err.Error(), "canary") {
			t.Errorf("%s : texte interne transmis", role)
		}
	}
	_, _ = io.WriteString(feed, "suite")
	_ = feed.Close()
	if err := <-neighbour; err != nil || out.String() != "suite" {
		t.Error("mission voisine interrompue", err, out.String())
	}
	// Témoin : la même allocation aboutit sous une limite suffisante.
	var n int
	if raceDetector {
		return
	}
	if err := Run(context.Background(), "memory", Limits{4 << 30, 1 << 20, 30}, nil, nil, io.Discard, &n); err != nil || n != 2048 {
		t.Error("témoin mémoire", err)
	}
}

func TestNothingLeaksToTheChildCommandLineAndCancellationKills(t *testing.T) {
	t.Setenv("GUARDIAN_SECRET", "SYNTHETIC")
	var report struct {
		Request   map[string]string
		Env, Args []string
	}
	if err := Run(context.Background(), "echo", normal, map[string]string{"token": "SYNTHETIC"}, strings.NewReader(""), io.Discard, &report); err != nil {
		t.Fatal(err)
	}
	if report.Request["token"] != "SYNTHETIC" || strings.Contains(strings.Join(append(report.Env, report.Args...), " "), "SYNTHETIC") {
		t.Error("jeton visible ou demande perdue", report)
	}
	gone := errors.New("bail perdu")
	ctx, cancel := context.WithCancelCause(context.Background())
	time.AfterFunc(300*time.Millisecond, func() { cancel(gone) })
	began := time.Now()
	if err := Run(ctx, "sleep", normal, nil, nil, io.Discard, nil); !errors.Is(err, gone) || time.Since(began) > 3*time.Second {
		t.Error("annulation", err)
	}
	if out, _ := exec.Command("pgrep", "-P", "1", "-f", Argument).Output(); len(out) > 0 {
		t.Error("processus orphelin", string(out))
	}
}
