package machinecmd

import (
	"context"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

// TestCodeNameCollisionSuggestsTheSuffixAndPrefillsIt is the R2-2 case: the name is taken at enrollment (Connect's
// 409), and the person must be told why and offered z-box-2, prefilled.
func TestCodeNameCollisionSuggestsTheSuffixAndPrefillsIt(t *testing.T) {
	t.Setenv("CI", "")
	t.Setenv("HSULAB_NO_TTY", "")
	streams, feed := iostreams.NewFeeder()
	defer feed.End()
	rolledBack := 0
	type result struct {
		res enrollResult
		err error
	}
	done := make(chan result, 1)
	go func() {
		res, err := enrollWithNames(context.Background(), namePlan{
			chooser: newNameChooser(streams, false, nil),
			def:     "z-box",
			attempt: func(_ context.Context, name string) (enrollResult, error) {
				if name == "z-box" {
					// Connect answers 409 machine_name_taken; this run installed the daemon before enrolling.
					return enrollResult{installed: true}, &clierr.Error{Exit: clierr.ExitConflict, Code: "machine_name_taken", Message: "a machine with this name exists"}
				}
				return enrollResult{Name: name}, nil
			},
			rollback: func(context.Context) error { rolledBack++; return nil },
		})
		done <- result{res, err}
	}()
	if err := feed.Answer("機器名稱 (z-box)", ""); err != nil {
		t.Fatal(err)
	}
	if err := feed.Answer("機器名稱 (z-box-2)", ""); err != nil {
		t.Fatal(err)
	}
	r := <-done
	if r.err != nil || r.res.Name != "z-box-2" {
		t.Fatalf("got %+v, %v", r.res, r.err)
	}
	out := streams.ErrOut.(interface{ String() string }).String()
	if !strings.Contains(out, "機器名稱 z-box 已被使用，建議 z-box-2。") {
		t.Errorf("the collision must be explained with the suggestion: %q", out)
	}
}

// TestNameConflictKeepsTheInstalledDaemon: the --code path keeps the daemon it installed when the name is taken,
// instead of removing it and installing it again (the enrollment never got past the name).
func TestNameConflictKeepsTheInstalledDaemon(t *testing.T) {
	t.Setenv("CI", "")
	t.Setenv("HSULAB_NO_TTY", "")
	streams, feed := iostreams.NewFeeder()
	defer feed.End()
	rollbacks := 0
	type result struct {
		res enrollResult
		err error
	}
	done := make(chan result, 1)
	go func() {
		res, err := enrollWithNames(context.Background(), namePlan{
			chooser:                     newNameChooser(streams, false, nil),
			def:                         "z-box",
			keepInstalledOnNameConflict: true,
			attempt: func(_ context.Context, name string) (enrollResult, error) {
				if name == "z-box" {
					return enrollResult{installed: true}, &clierr.Error{Exit: clierr.ExitConflict, Code: "machine_name_taken"}
				}
				return enrollResult{Name: name}, nil
			},
			rollback: func(context.Context) error { rollbacks++; return nil },
		})
		done <- result{res, err}
	}()
	if err := feed.Answer("機器名稱 (z-box)", ""); err != nil {
		t.Fatal(err)
	}
	if err := feed.Answer("機器名稱 (z-box-2)", ""); err != nil {
		t.Fatal(err)
	}
	if r := <-done; r.err != nil || r.res.Name != "z-box-2" {
		t.Fatalf("got %+v, %v", r.res, r.err)
	}
	if rollbacks != 0 {
		t.Fatalf("a name conflict must keep the installed daemon, rolled back %d times", rollbacks)
	}
}
