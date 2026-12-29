//go:build !windows

package tray

import (
	"context"
	"sync"
)

type headlessController struct {
	mu     sync.Mutex
	status Status
	cb     Callbacks
	stopCh chan struct{}
	once   sync.Once
}

// New creates a headless tray controller for non-Windows platforms and CI.
func New(initial Status, cb Callbacks) Controller {
	return &headlessController{
		status: initial,
		cb:     cb,
		stopCh: make(chan struct{}),
	}
}

func (h *headlessController) Run(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return nil
	case <-h.stopCh:
		return nil
	}
}

func (h *headlessController) UpdateStatus(st Status) {
	h.mu.Lock()
	h.status = st
	h.mu.Unlock()
}

func (h *headlessController) Stop() {
	h.once.Do(func() {
		close(h.stopCh)
	})
}

// OpenBrowser is a no-op outside Windows desktop mode.
func OpenBrowser(_ string) error {
	return nil
}
