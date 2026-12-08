package gateway

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
)

func Config() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	}
}

func Keys() {
	rsa.GenerateKey(rand.Reader, 4096)
	ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mlkem.GenerateKey768()
}
