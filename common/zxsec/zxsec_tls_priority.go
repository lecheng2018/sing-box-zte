package zxsec

import (
	"sync"
	_ "unsafe" // for go:linkname to TLS 1.3 NoAES default cipher lists
)

//go:linkname stdlibTLS13NoAES crypto/tls.defaultCipherSuitesTLS13NoAES
var stdlibTLS13NoAES []uint16

// extraTLS13NoAESLists holds pointers to other TLS stacks' TLS 1.3 NoAES lists
// (registered by zxsec_utls.go under the with_utls build tag).
var extraTLS13NoAESLists []*[]uint16

// tls12PreferencePair is a TLS 1.2 (cipherSuitesPreferenceOrderNoAES,
// cipherSuitesPreferenceOrder) pair reachable only via unmarked linkname,
// registered under the badlinkname build tag (release builds use -checklinkname=0).
type tls12PreferencePair struct {
	noAES *[]uint16
	aes   *[]uint16
}

var tls12PreferencePairs []tls12PreferencePair

var (
	tls13PriorityMu      sync.Mutex
	tls13AESPreferredNow bool
	origTLS13Lists       [][]uint16
	origTLS12NoAES       [][]uint16
	tls13OrigSaved       bool
)

const tlsSuiteChaCha20Poly1305SHA256 uint16 = 0x1303

func tls13NoAESLists() []*[]uint16 {
	return append([]*[]uint16{&stdlibTLS13NoAES}, extraTLS13NoAESLists...)
}

// setZXSecTLS13AESPreferred reorders the default preference lists used on CPUs
// without ARMv8 AES instructions (such as the ZX279133 Cortex-A53), so crypto/tls
// and uTLS (HelloGolang / server side) prefer SEC hardware AES-GCM over software
// ChaCha20-Poly1305. Only the order changes, never the set of suites. Browser uTLS
// fingerprints send explicit ClientHelloSpec lists and stay byte-identical.
func setZXSecTLS13AESPreferred(prefer bool) {
	tls13PriorityMu.Lock()
	defer tls13PriorityMu.Unlock()

	lists := tls13NoAESLists()
	if !tls13OrigSaved {
		origTLS13Lists = make([][]uint16, len(lists))
		for i, l := range lists {
			origTLS13Lists[i] = append([]uint16(nil), (*l)...)
		}
		origTLS12NoAES = make([][]uint16, len(tls12PreferencePairs))
		for i, p := range tls12PreferencePairs {
			origTLS12NoAES[i] = append([]uint16(nil), (*p.noAES)...)
		}
		tls13OrigSaved = true
	}

	for i, l := range lists {
		if prefer {
			*l = []uint16{
				tlsSuiteAES128GCMSHA256,
				tlsSuiteAES256GCMSHA384,
				tlsSuiteChaCha20Poly1305SHA256,
			}
		} else if i < len(origTLS13Lists) {
			*l = append([]uint16(nil), origTLS13Lists[i]...)
		}
	}
	for i, p := range tls12PreferencePairs {
		if prefer {
			*p.noAES = append([]uint16(nil), (*p.aes)...)
		} else if i < len(origTLS12NoAES) {
			*p.noAES = append([]uint16(nil), origTLS12NoAES[i]...)
		}
	}
	tls13AESPreferredNow = prefer
}

func zxsecHardwareAESPreferred() bool {
	if zxsecDisabled.Load() {
		return false
	}
	b := zxsecGetBackend()
	if b == nil {
		return false
	}
	mask := b.Info().AlgMask
	return (mask & ((uint64(1) << 1) | (uint64(1) << 2))) != 0
}
