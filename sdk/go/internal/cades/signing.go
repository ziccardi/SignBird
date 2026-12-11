package cades

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"slices"

	"github.com/digitorus/pkcs7"
)

var signingCertificateV2OID = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}

type issuerSerial struct {
	Issuer []asn1.RawValue
	Serial *big.Int
}

type essCertIDv2 struct {
	CertHash     []byte
	IssuerSerial issuerSerial
}

type signingCertificateV2 struct {
	Certs []essCertIDv2
}

// ParseCertificates decodes a signing certificate and its optional issuer chain.
func ParseCertificates(leafPEM, chainPEM string) (*x509.Certificate, []*x509.Certificate, error) {
	leaf, err := parsePEM(leafPEM)
	if err != nil || len(leaf) != 1 {
		return nil, nil, errors.New("expected exactly one PEM signing certificate")
	}
	chain, err := parsePEM(chainPEM)
	return leaf[0], chain, err
}

func parsePEM(input string) ([]*x509.Certificate, error) {
	var certificates []*x509.Certificate
	for remaining := bytes.TrimSpace([]byte(input)); len(remaining) != 0; remaining = bytes.TrimSpace(remaining) {
		block, rest := pem.Decode(remaining)
		if block == nil || block.Type != "CERTIFICATE" || !bytes.HasPrefix(remaining, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, errors.New("invalid certificate PEM")
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse certificate: %w", err)
		}
		certificates = append(certificates, certificate)
		remaining = rest
	}
	return certificates, nil
}

// SignBES builds an attached CAdES Baseline-B signature using an external signer.
func SignBES(content []byte, leaf *x509.Certificate, chain []*x509.Certificate,
	sign func(scheme string, digest []byte) ([]byte, error)) ([]byte, error) {
	container, err := pkcs7.NewSignedData(content)
	if err != nil {
		return nil, err
	}
	container.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	fingerprint := sha256.Sum256(leaf.Raw)
	attribute := signingCertificateV2{Certs: []essCertIDv2{{
		CertHash: fingerprint[:],
		IssuerSerial: issuerSerial{
			Issuer: []asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 4, IsCompound: true, Bytes: leaf.RawIssuer}},
			Serial: leaf.SerialNumber,
		},
	}}}
	remote := externalSigner{key: leaf.PublicKey, sign: sign}
	err = container.AddSigner(leaf, remote, pkcs7.SignerInfoConfig{
		ExtraSignedAttributes: []pkcs7.Attribute{{Type: signingCertificateV2OID, Value: attribute}},
	})
	if err != nil {
		return nil, err
	}
	seen := []*x509.Certificate{leaf}
	for _, certificate := range chain {
		if !slices.ContainsFunc(seen, certificate.Equal) {
			container.AddCertificate(certificate)
			seen = append(seen, certificate)
		}
	}
	return container.Finish()
}

type externalSigner struct {
	key  crypto.PublicKey
	sign func(string, []byte) ([]byte, error)
}

func (s externalSigner) Public() crypto.PublicKey { return s.key }

func (s externalSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts.HashFunc() != crypto.SHA256 || len(digest) != sha256.Size {
		return nil, errors.New("expected a SHA-256 digest of CMS signed attributes")
	}
	var scheme string
	switch s.key.(type) {
	case *rsa.PublicKey:
		scheme = "RSASSA-PKCS1-v1_5"
	case *ecdsa.PublicKey:
		scheme = "ECDSA"
	default:
		return nil, errors.New("unsupported signing key")
	}
	signature, err := s.sign(scheme, digest)
	if err != nil {
		return nil, err
	}
	switch key := s.key.(type) {
	case *rsa.PublicKey:
		if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest, signature); err != nil {
			return nil, fmt.Errorf("verify remote RSA signature: %w", err)
		}
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(key, digest, signature) {
			return nil, errors.New("remote ECDSA signature does not match the signing certificate")
		}
	}
	return signature, nil
}
