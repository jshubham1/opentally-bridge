//go:build !windows

package tray

type noopSingleInstanceLock struct{}

// AcquireSingleInstance is a clean no-op outside Windows desktop mode.
func AcquireSingleInstance(_ string) (SingleInstanceLock, error) {
	return &noopSingleInstanceLock{}, nil
}

func (*noopSingleInstanceLock) Release() error {
	return nil
}
