//go:build with_acme

package inbound

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"testing"

	"github.com/caddyserver/certmagic"
)

func TestACMEDefaultKeyTypeP384(t *testing.T) {
	priv, err := certmagic.Default.KeySource.GenerateKey()
	if err != nil {
		t.Fatalf("Default.KeySource.GenerateKey: %v", err)
	}
	ecKey, ok := priv.(*ecdsa.PrivateKey)
	if !ok || ecKey.Curve != elliptic.P384() {
		t.Fatalf("Default.KeySource generated %T (curve=%v), want *ecdsa.PrivateKey P-384", priv, ecKey)
	}

	var cm *certmagic.Config
	cache := certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) {
			return cm, nil
		},
	})
	defer cache.Stop()

	// Matches sing-box/common/tls/acme.go, which leaves KeySource nil.
	cm = certmagic.New(cache, certmagic.Config{
		Storage: &certmagic.FileStorage{Path: t.TempDir()},
	})
	inherited, err := cm.KeySource.GenerateKey()
	if err != nil {
		t.Fatalf("inherited KeySource.GenerateKey: %v", err)
	}
	ecInherited, ok := inherited.(*ecdsa.PrivateKey)
	if !ok || ecInherited.Curve != elliptic.P384() {
		t.Fatalf("inherited KeySource generated %T (curve=%v), want *ecdsa.PrivateKey P-384", inherited, ecInherited)
	}
}
