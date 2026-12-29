//go:build !windows

package backup

func findRunningTallyIniPaths() []string {
	return nil
}
