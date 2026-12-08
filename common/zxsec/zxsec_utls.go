//go:build with_utls

package zxsec

import (
	"reflect"
	"unsafe"

	utls "github.com/metacubex/utls"
)

//go:linkname metacubexUTLS13NoAES github.com/metacubex/utls.defaultCipherSuitesTLS13NoAES
var metacubexUTLS13NoAES []uint16

// Registered from a package-level var initializer so it runs before the package
// init() in zxsec_linux.go / zxsec_other.go opens the device and applies priority.
var _ = registerUTLSZXSec()

func registerUTLSZXSec() bool {
	extraTLS13NoAESLists = append(extraTLS13NoAESLists, &metacubexUTLS13NoAES)
	tlsConnResolvers = append(tlsConnResolvers, func(cur any) (reflect.Type, unsafe.Pointer, bool, bool) {
		switch v := cur.(type) {
		case *utls.UConn:
			if v == nil || v.Conn == nil {
				return nil, nil, false, true
			}
			return reflect.TypeOf(v.Conn).Elem(), unsafe.Pointer(v.Conn), true, true
		case *utls.Conn:
			if v == nil {
				return nil, nil, false, true
			}
			return reflect.TypeOf(v).Elem(), unsafe.Pointer(v), true, true
		}
		return nil, nil, false, false
	})
	return true
}
