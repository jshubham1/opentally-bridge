package tray

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestHeadlessTrayControllerLifecycle(t *testing.T) {
	ctrl := New(Status{State: "online", Tooltip: "OpenTally Bridge"}, Callbacks{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- ctrl.Run(ctx)
	}()

	ctrl.UpdateStatus(Status{State: "syncing", Tooltip: "Syncing..."})
	ctrl.Stop()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected clean Stop, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("tray controller did not exit after Stop")
	}

	isSvc, err := IsWindowsService()
	if err != nil || isSvc {
		t.Fatalf("expected non-Windows service=false, got isSvc=%v err=%v", isSvc, err)
	}
	if err := RunAsService("OpenTallyBridge", nil, nil); !errors.Is(err, ErrWindowsServiceUnsupported) {
		t.Fatalf("expected ErrWindowsServiceUnsupported, got %v", err)
	}
}
