//go:build with_utls && badlinkname

package zxsec

import _ "unsafe" // for go:linkname

//go:linkname utlsTLS12PreferenceNoAES github.com/metacubex/utls.cipherSuitesPreferenceOrderNoAES
var utlsTLS12PreferenceNoAES []uint16

//go:linkname utlsTLS12Preference github.com/metacubex/utls.cipherSuitesPreferenceOrder
var utlsTLS12Preference []uint16

var _ = registerUTLSTLS12Preference()

func registerUTLSTLS12Preference() bool {
	tls12PreferencePairs = append(tls12PreferencePairs, tls12PreferencePair{
		noAES: &utlsTLS12PreferenceNoAES,
		aes:   &utlsTLS12Preference,
	})
	return true
}
