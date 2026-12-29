//go:build !linux

package sandbox

func denyInspection() error { return ErrUnavailable }
