package daemoncmd

import (
	"testing"
	"time"
)

// A recheck that arrives while a reconcile runs is not dropped: the reconcile runs once more after the current one.
func TestReconcileRequestDuringRunRunsAgain(t *testing.T) {
	var g reconcileGate
	started := make(chan struct{})
	release := make(chan struct{})
	done := make(chan struct{}, 4)
	calls := 0
	run := func() {
		calls++
		if calls == 1 {
			close(started)
			<-release
		}
		done <- struct{}{}
	}

	g.request(run)
	<-started
	g.request(run) // during the first run: must be remembered, not dropped
	g.request(run) // a second request during the same run is coalesced into the one pending run
	close(release)

	for i := 0; i < 2; i++ {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("reconcile ran %d times, want 2", i)
		}
	}
	select {
	case <-done:
		t.Fatal("reconcile ran a third time for two requests")
	case <-time.After(50 * time.Millisecond):
	}
}

// With nothing pending, a request starts a run again and the gate settles back to idle.
func TestReconcileGateIdlesAfterRun(t *testing.T) {
	var g reconcileGate
	done := make(chan struct{}, 2)
	run := func() { done <- struct{}{} }
	g.request(run)
	<-done
	// The runner clears running after run returns; wait for it to settle before the next request.
	deadline := time.Now().Add(5 * time.Second)
	for {
		g.mu.Lock()
		idle := !g.running
		g.mu.Unlock()
		if idle || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	g.request(run)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("request after idle did not run")
	}
}
