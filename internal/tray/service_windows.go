//go:build windows

package tray

import (
	"context"

	"golang.org/x/sys/windows/svc"
)

// IsWindowsService reports whether the process was launched by the Windows Service Control Manager.
func IsWindowsService() (bool, error) {
	return svc.IsWindowsService()
}

type scmHandler struct {
	runFn         func(ctx context.Context) error
	onPowerResume func()
}

func (h *scmHandler) Execute(args []string, req <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown | svc.AcceptPowerEvent
	changes <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	runDone := make(chan error, 1)
	go func() {
		runDone <- h.runFn(ctx)
	}()

	changes <- svc.Status{State: svc.Running, Accepts: accepted}

	for {
		select {
		case err := <-runDone:
			changes <- svc.Status{State: svc.StopPending}
			if err != nil && err != context.Canceled {
				return false, 1
			}
			return false, 0
		case cr := <-req:
			switch cr.Cmd {
			case svc.Interrogate:
				changes <- cr.CurrentStatus
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				cancel()
				<-runDone
				return false, 0
			case svc.PowerEvent:
				if (cr.EventType == pbtApmResumeAutomatic || cr.EventType == pbtApmResumeSuspend) && h.onPowerResume != nil {
					go h.onPowerResume()
				}
			}
		}
	}
}

// RunAsService runs runFn under the Windows Service Control Manager (for --service / Mode A VSS).
func RunAsService(serviceName string, runFn func(ctx context.Context) error, onPowerResume func()) error {
	if serviceName == "" {
		serviceName = "OpenTallyBridge"
	}
	return svc.Run(serviceName, &scmHandler{
		runFn:         runFn,
		onPowerResume: onPowerResume,
	})
}
