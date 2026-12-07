//go:build with_acme

package inbound

import "github.com/caddyserver/certmagic"

func init() {
	// Use ECDSA P-384 instead of certmagic's P-256 default for ACME certificates.
	// sing-box's startACME leaves Config.KeySource nil so certmagic.New inherits
	// certmagic.Default.KeySource.
	certmagic.Default.KeySource = certmagic.StandardKeyGenerator{KeyType: certmagic.P384}
}
