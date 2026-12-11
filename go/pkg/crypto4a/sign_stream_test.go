package crypto4a

import (
	"bytes"
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"io"
	"math/big"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"github.com/Crypto4A-Labs/mtc-integration/go/pkg/pb/keymanpb"
)

type streamKeyman struct {
	*fakeKeyman
	finalErr error
}

func (f *streamKeyman) SignStream(_ context.Context, stream *connect.BidiStream[keymanpb.RequestSignStream, keymanpb.ResponseSignStream]) error {
	init, err := stream.Receive()
	if err != nil {
		return err
	}
	params := init.GetParameters()
	if !bytes.Equal(params.GetPrivateKeyUuid(), keyID[:]) {
		return errors.New("expected signing parameters with the private key UUID")
	}
	if err := stream.Send(&keymanpb.ResponseSignStream{Phase: &keymanpb.ResponseSignStream_InitializedOk{InitializedOk: true}}); err != nil {
		return err
	}
	req := &keymanpb.RequestSign{Parameters: params}
	for {
		msg, err := stream.Receive()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if len(msg.GetData()) == 0 || proto.Size(msg) >= unarySignLimit {
			return errors.New("expected a data chunk smaller than the Keyman message limit")
		}
		req.Data = append(req.Data, msg.GetData()...)
	}
	resp, err := f.sign(req, false)
	if err != nil {
		return err
	}
	f.lastMech = "stream:" + f.lastMech
	if err := stream.Send(&keymanpb.ResponseSignStream{Phase: &keymanpb.ResponseSignStream_Signature{Signature: resp.Msg.Signature}}); err != nil {
		return err
	}
	return f.finalErr
}

func TestLargeCRL(t *testing.T) {
	key := must(mldsa.GenerateKey(mldsa.MLDSA44()))
	fake := &streamKeyman{fakeKeyman: &fakeKeyman{key: key}}
	s, err := testConn(t, fake).Signer(t.Context(), keyID)
	if err != nil {
		t.Fatal(err)
	}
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
	if len(crl.RawTBSRevocationList) < unarySignLimit || fake.lastMech != "stream:ML-DSA-44" {
		t.Fatalf("signed %d TBS bytes with %q", len(crl.RawTBSRevocationList), fake.lastMech)
	}
	if err := crl.CheckSignatureFrom(issuer); err != nil {
		t.Fatal(err)
	}
}

func TestSignStreamBoundary(t *testing.T) {
	key := must(mldsa.GenerateKey(mldsa.MLDSA44()))
	fake := &streamKeyman{fakeKeyman: &fakeKeyman{key: key}}
	s, err := testConn(t, fake).Signer(t.Context(), keyID)
	if err != nil {
		t.Fatal(err)
	}
	params := must(s.(*signer).parameters(crypto.Hash(0)))
	message := make([]byte, unarySignLimit-1)
	overhead := proto.Size(&keymanpb.RequestSign{Parameters: params, Data: message}) - len(message)
	for _, tt := range []struct {
		wireSize int
		wantMech string
	}{
		{unarySignLimit - 1, "ML-DSA-44"},
		{unarySignLimit, "stream:ML-DSA-44"},
	} {
		if _, err := s.Sign(nil, message[:tt.wireSize-overhead], crypto.Hash(0)); err != nil {
			t.Fatal(err)
		}
		if fake.lastMech != tt.wantMech {
			t.Errorf("signed %d-byte request with %q, want %q", tt.wireSize, fake.lastMech, tt.wantMech)
		}
	}
}

func TestSignStreamFinalError(t *testing.T) {
	key := must(mldsa.GenerateKey(mldsa.MLDSA44()))
	fake := &streamKeyman{
		fakeKeyman: &fakeKeyman{key: key},
		finalErr:   connect.NewError(connect.CodeAborted, errors.New("signing aborted")),
	}
	s := must(testConn(t, fake).Signer(t.Context(), keyID))
	sig, err := s.Sign(nil, make([]byte, unarySignLimit), crypto.Hash(0))
	if sig != nil || connect.CodeOf(err) != connect.CodeAborted {
		t.Errorf("Sign returned %d signature bytes and %v, want only Aborted", len(sig), err)
	}
}
