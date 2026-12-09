package main

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
)

func legacyTLSConfig() *tls.Config {
	_ = rsa.PrivateKey{}
	_ = ecdsa.PrivateKey{}
	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519},
	}
}
