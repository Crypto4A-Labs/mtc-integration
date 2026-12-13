package crypto4a

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/Crypto4A-Labs/mtc-integration/go/pkg/pb/keymanpb"
)

func TestLargeCRL(t *testing.T) {
	key := must(mldsa.GenerateKey(mldsa.MLDSA44()))
	s, fake := testSigner(t, key)
	issuer := &x509.Certificate{
		PublicKey: s.Public(), PublicKeyAlgorithm: x509.MLDSA,
		Subject: pkix.Name{CommonName: "CRL issuer"}, SubjectKeyId: []byte{1},
		KeyUsage: x509.KeyUsageCRLSign,
	}
	now := time.Now().UTC()
	// Pad the TBS with one extension to reach the limit without generating
	// tens of thousands of revoked entries.
	ext := pkix.Extension{Id: asn1.ObjectIdentifier{1, 2, 3}, Value: must(asn1.Marshal(make([]byte, unarySignLimit)))}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour),
		ExtraExtensions: []pkix.Extension{ext},
	}, issuer, s)
	if err != nil {
		t.Fatal(err)
	}
	crl := must(x509.ParseRevocationList(der))
	if len(crl.RawTBSRevocationList) < unarySignLimit || fake.lastMech != "digest:ML-DSA-44" {
		t.Fatalf("signed %d TBS bytes with %q", len(crl.RawTBSRevocationList), fake.lastMech)
	}
	if err := crl.CheckSignatureFrom(issuer); err != nil {
		t.Fatal(err)
	}
}

func TestExternalMuBoundary(t *testing.T) {
	key := must(mldsa.GenerateKey(mldsa.MLDSA44()))
	s, fake := testSigner(t, key)
	opts := &mldsa.Options{Context: "nonempty domain"}
	params := must(s.(*signer).parameters(opts))
	message := make([]byte, unarySignLimit-1)
	overhead := proto.Size(&keymanpb.RequestSign{Parameters: params, Data: message}) - len(message)
	for _, tt := range []struct {
		wireSize int
		wantMech string
	}{
		{unarySignLimit - 1, "ML-DSA-44"},
		{unarySignLimit, "digest:ML-DSA-44"},
	} {
		data := message[:tt.wireSize-overhead]
		sig, err := s.Sign(nil, data, opts)
		if err != nil {
			t.Fatal(err)
		}
		if err := mldsa.Verify(key.PublicKey(), data, sig, opts); err != nil {
			t.Fatal(err)
		}
		if fake.lastMech != tt.wantMech {
			t.Errorf("signed %d-byte request with %q, want %q", tt.wireSize, fake.lastMech, tt.wantMech)
		}
	}
}

func TestExternalMuRejectsLongContext(t *testing.T) {
	signer, _ := testSigner(t, must(mldsa.GenerateKey(mldsa.MLDSA44())))
	opts := &mldsa.Options{Context: string(make([]byte, 256))}
	if _, err := signer.Sign(nil, make([]byte, unarySignLimit), opts); err == nil {
		t.Fatal("Sign accepted a 256-byte ML-DSA context")
	}
}
