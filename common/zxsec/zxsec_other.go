//go:build !linux

package zxsec

import "zte/zx279133sec"

func init() {
	initZXSecWithOpener(openPlatformZXSecBackend)
}

func openPlatformZXSecBackend() (zxsecBackend, error) {
	return nil, zx279133sec.ErrUnavailable
}

func syncNPUTunDevice(_ string) error {
	return zx279133sec.ErrUnavailable
}
