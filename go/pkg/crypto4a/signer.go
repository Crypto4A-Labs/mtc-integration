package crypto4a

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"slices"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"github.com/Crypto4A-Labs/mtc-integration/go/pkg/pb/cryptopb"
	"github.com/Crypto4A-Labs/mtc-integration/go/pkg/pb/keymanpb"
)

type signer struct {
	conn *Conn
	key  KeyID
	pub  crypto.PublicKey
}

func (s *signer) Public() crypto.PublicKey { return s.pub }

// Sign signs in the QxHSM. rand is ignored: the QxHSM provides the randomness.
//
// For ML-DSA, a zero opts.HashFunc signs message as pure ML-DSA, with the
// context string of a [*mldsa.Options]. SHA-512 signs a digest as HashML-DSA.
// ECDSA signs a SHA-256, SHA-384 or SHA-512 digest and
// returns an ASN.1 signature. Ed25519 signs message as pure Ed25519.
func (s *signer) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil {
		opts = crypto.Hash(0)
	}
	params, err := s.parameters(opts)
	if err != nil {
		return nil, fmt.Errorf("crypto4a: key %s: %w", s.key, err)
	}
	h := opts.HashFunc()
	if h != 0 && len(message) != h.Size() {
		return nil, fmt.Errorf("crypto4a: key %s: digest is %d bytes, want %d for %v", s.key, len(message), h.Size(), h)
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.conn.signTimeout)
	defer cancel()
	sig, err := s.conn.sign(ctx, &keymanpb.RequestSign{Parameters: params, Data: message}, h != 0)
	if err != nil {
		return nil, fmt.Errorf("crypto4a: signing with key %s: %w", s.key, err)
	}
	if len(sig) == 0 {
		return nil, fmt.Errorf("crypto4a: signing with key %s: Keyman returned an empty signature", s.key)
	}
	return sig, nil
}

// Keyman's unary Sign accepts protobuf messages smaller than 2 MiB.
const unarySignLimit = 2 << 20

func (c *Conn) sign(ctx context.Context, req *keymanpb.RequestSign, digest bool) ([]byte, error) {
	sign := c.keyman.Sign
	if digest {
		sign = c.keyman.SignDigest
	} else if proto.Size(req) >= unarySignLimit {
		return c.signStream(ctx, req)
	}
	resp, err := sign(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	return resp.Msg.GetSignature().GetValue(), nil
}

func (c *Conn) signStream(ctx context.Context, req *keymanpb.RequestSign) ([]byte, error) {
	stream := c.keyman.SignStream(ctx)
	defer stream.CloseResponse()
	sendErr := stream.Send(&keymanpb.RequestSignStream{
		Value: &keymanpb.RequestSignStream_Parameters{Parameters: req.Parameters},
	})
	for chunk := range slices.Chunk(req.Data, 1<<20) {
		if sendErr != nil {
			break
		}
		sendErr = stream.Send(&keymanpb.RequestSignStream{Value: &keymanpb.RequestSignStream_Data{Data: chunk}})
	}
	if err := stream.CloseRequest(); sendErr == nil {
		sendErr = err
	}
	// If the server rejected the request, Send may return EOF. Receive
	// delivers the gRPC status, including errors sent after a signature.
	if sendErr != nil && !errors.Is(sendErr, io.EOF) {
		return nil, sendErr
	}
	var signature []byte
	for {
		resp, err := stream.Receive()
		if errors.Is(err, io.EOF) {
			return signature, sendErr
		}
		if err != nil {
			return nil, err
		}
		if sig := resp.GetSignature(); sig != nil {
			signature = sig.GetValue()
		}
	}
}

// digestNames are the digest names used in Keyman signing mechanism labels.
var digestNames = map[crypto.Hash]string{
	crypto.SHA256: "SHA256",
	crypto.SHA384: "SHA384",
	crypto.SHA512: "SHA512",
}

// parameters returns the Keyman sign parameters for opts and the key type.
func (s *signer) parameters(opts crypto.SignerOpts) (*keymanpb.SignOperationParameters, error) {
	p := &keymanpb.SignOperationParameters{PrivateKeyUuid: s.key[:]}
	h := opts.HashFunc()
	digest, digestOK := digestNames[h]
	switch pub := s.pub.(type) {
	case *mldsa.PublicKey:
		name := pub.Parameters().String()
		switch {
		case h == 0:
			var context string
			if o, ok := opts.(*mldsa.Options); ok && o != nil {
				context = o.Context
			}
			p.Mechanism = &cryptopb.SigningMechanism{Type: &cryptopb.SigningMechanism_WithContext{
				WithContext: &cryptopb.SigningMechanismWithContext{Type: name, Context: []byte(context)},
			}}
		case h == crypto.SHA512: // the only HashML-DSA digest Keyman offers
			p.Mechanism = simpleMechanism(name + "-WITH-SHA512")
		default:
			return nil, fmt.Errorf("unsupported HashML-DSA hash %v, only SHA-512 is supported", h)
		}
	case *ecdsa.PublicKey:
		if !digestOK {
			return nil, fmt.Errorf("unsupported ECDSA hash %v", h)
		}
		p.Mechanism = simpleMechanism("ECDSA_" + digest)
		p.SignatureEncoding = cryptopb.SignatureEncoding_SIGNATURE_ENCODING_CERTIFICATE
	case ed25519.PublicKey:
		if o, ok := opts.(*ed25519.Options); h != 0 || ok && o != nil && o.Context != "" {
			return nil, errors.New("only pure Ed25519 is supported")
		}
		p.Mechanism = simpleMechanism("EdDSA_Ed25519")
	default:
		return nil, fmt.Errorf("unsupported public key type %T", pub)
	}
	return p, nil
}

func simpleMechanism(name string) *cryptopb.SigningMechanism {
	return &cryptopb.SigningMechanism{Type: &cryptopb.SigningMechanism_Simple{
		Simple: &cryptopb.SigningMechanismSimple{Type: name},
	}}
}

var (
	oidP256    = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
	oidP384    = asn1.ObjectIdentifier{1, 3, 132, 0, 34}
	oidP521    = asn1.ObjectIdentifier{1, 3, 132, 0, 35}
	oidEd25519 = asn1.ObjectIdentifier{1, 3, 101, 112}
)

// publicKey converts a Keyman public key to its crypto package type.
func publicKey(pk *cryptopb.PublicKey) (crypto.PublicKey, error) {
	switch k := pk.GetType().(type) {
	case *cryptopb.PublicKey_MlDsa:
		for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
			if params.String() == k.MlDsa.GetParameterSet() {
				return mldsa.NewPublicKey(params, k.MlDsa.GetValue())
			}
		}
		return nil, fmt.Errorf("unsupported ML-DSA parameter set %q", k.MlDsa.GetParameterSet())
	case *cryptopb.PublicKey_Ec:
		oid, err := parseOID(k.Ec.GetCurveOid())
		if err != nil {
			return nil, err
		}
		var curve elliptic.Curve
		switch {
		case oid.Equal(oidP256):
			curve = elliptic.P256()
		case oid.Equal(oidP384):
			curve = elliptic.P384()
		case oid.Equal(oidP521):
			curve = elliptic.P521()
		default:
			return nil, fmt.Errorf("unsupported EC curve %v", oid)
		}
		size := (curve.Params().BitSize + 7) / 8
		// Coordinates are big-endian integers, which may be shorter than the
		// field size or carry a leading zero sign byte.
		x := bytes.TrimLeft(k.Ec.GetPoint().GetX(), "\x00")
		y := bytes.TrimLeft(k.Ec.GetPoint().GetY(), "\x00")
		if len(x) > size || len(y) > size {
			return nil, fmt.Errorf("invalid EC point: %d-byte x and %d-byte y for a %d-byte field", len(x), len(y), size)
		}
		point := make([]byte, 1+2*size)
		point[0] = 4 // uncompressed
		copy(point[1+size-len(x):], x)
		copy(point[1+2*size-len(y):], y)
		return ecdsa.ParseUncompressedPublicKey(curve, point)
	case *cryptopb.PublicKey_Edwards:
		oid, err := parseOID(k.Edwards.GetCurveOid())
		if err != nil {
			return nil, err
		}
		if !oid.Equal(oidEd25519) || len(k.Edwards.GetPublicKey()) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("unsupported Edwards key on curve %v", oid)
		}
		return ed25519.PublicKey(k.Edwards.GetPublicKey()), nil
	default:
		return nil, fmt.Errorf("unsupported public key type %T", k)
	}
}

// parseOID parses a DER-encoded curve OID.
func parseOID(der []byte) (asn1.ObjectIdentifier, error) {
	var oid asn1.ObjectIdentifier
	if rest, err := asn1.Unmarshal(der, &oid); err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("invalid curve OID %x", der)
	}
	return oid, nil
}
