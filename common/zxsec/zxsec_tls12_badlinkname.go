//go:build badlinkname

package zxsec

import _ "unsafe" // for go:linkname

//go:linkname stdlibTLS12PreferenceNoAES crypto/tls.cipherSuitesPreferenceOrderNoAES
var stdlibTLS12PreferenceNoAES []uint16

//go:linkname stdlibTLS12Preference crypto/tls.cipherSuitesPreferenceOrder
var stdlibTLS12Preference []uint16

var _ = registerStdlibTLS12Preference()

func registerStdlibTLS12Preference() bool {
	tls12PreferencePairs = append(tls12PreferencePairs, tls12PreferencePair{
		noAES: &stdlibTLS12PreferenceNoAES,
		aes:   &stdlibTLS12Preference,
	})
	return true
}
