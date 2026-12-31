//go:build !darwin

package app

// AutostartManager controls OS login auto-start integration.
type AutostartManager interface {
	Supported() bool
	IsEnabled() bool
	SetEnabled(enabled bool, programArgs []string) error
	PlistPath() string
}

type noopAutostart struct{}

func NewAutostartManager(_ bool) AutostartManager { return noopAutostart{} }

func (noopAutostart) Supported() bool                 { return false }
func (noopAutostart) IsEnabled() bool                 { return false }
func (noopAutostart) SetEnabled(bool, []string) error { return nil }
func (noopAutostart) PlistPath() string               { return "" }
