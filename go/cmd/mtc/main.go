// Command mtc is a scratchpad CLI for trying the QxHSM against MTC needs.
package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"fmt"
	"log"
	"net/http"
	"os"

	"connectrpc.com/connect"
	"github.com/spf13/cobra"

	"github.com/Crypto4A-Labs/mtc-integration/go/pkg/crypto4a"
	"github.com/Crypto4A-Labs/mtc-integration/go/pkg/pb/keymanpb"
	"github.com/Crypto4A-Labs/mtc-integration/go/pkg/pb/keymanpb/keymanpbconnect"
	"github.com/Crypto4A-Labs/mtc-integration/go/pkg/pb/protocolpb"
)

func main() {
	var url string
	root := &cobra.Command{Use: "mtc", Short: "Scratchpad CLI for the QxHSM MTC work", SilenceUsage: true}

	var genType, message string
	roundtrip := &cobra.Command{
		Use:   "roundtrip",
		Short: "Generate a key pair, sign, verify, then delete both keys",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runRoundtrip(cmd.Context(), url, genType, []byte(message))
		},
	}
	roundtrip.Flags().StringVar(&url, "url", "", "Keyman gRPC endpoint, e.g. http://qxhsm:port")
	roundtrip.MarkFlagRequired("url")
	roundtrip.Flags().StringVar(&genType, "generation-type", "ML-DSA-44", "key pair generation type, as listed by Keyman recite")
	roundtrip.Flags().StringVar(&message, "message", "hello, MTC", "message to sign")
	root.AddCommand(roundtrip)

	recite := &cobra.Command{
		Use:   "recite",
		Short: "List the key pair generation types and signing mechanisms of the HSM",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runRecite(cmd.Context(), url)
		},
	}
	recite.Flags().StringVar(&url, "url", "", "Keyman gRPC endpoint, e.g. http://qxhsm:port")
	recite.MarkFlagRequired("url")
	root.AddCommand(recite)

	if err := root.ExecuteContext(context.Background()); err != nil {
		os.Exit(1)
	}
}

// newHTTPClient returns a client that speaks HTTP/2 over TLS or cleartext.
func newHTTPClient() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Protocols = new(http.Protocols)
	t.Protocols.SetHTTP2(true)
	t.Protocols.SetUnencryptedHTTP2(true)
	t.MaxResponseHeaderBytes = 32 << 20
	return &http.Client{Transport: t}
}

func runRoundtrip(ctx context.Context, url, genType string, msg []byte) error {
	hc := newHTTPClient()
	keyman := keymanpbconnect.NewKeymanClient(hc, url, connect.WithGRPC())

	gen, err := keyman.GenerateKeyPair(ctx, connect.NewRequest(&keymanpb.RequestGenerateKeyPair{
		GenerationType:       genType,
		PublicKeyDescriptor:  capability(protocolpb.HsmKeyCapability_HSM_KEY_CAPABILITY_VERIFY),
		PrivateKeyDescriptor: capability(protocolpb.HsmKeyCapability_HSM_KEY_CAPABILITY_SIGN),
	}))
	if err != nil {
		return fmt.Errorf("generate key pair: %w", err)
	}
	pubID := gen.Msg.GetPublicKeyUuid()
	privIDs := gen.Msg.GetPrivateKeyUuids()
	for _, id := range append([][]byte{pubID}, privIDs...) {
		defer func() {
			if _, err := keyman.DeleteObject(ctx, connect.NewRequest(&keymanpb.RequestDeleteObject{ObjectUuid: id})); err != nil {
				log.Printf("delete %x: %v", id, err)
			} else {
				log.Printf("deleted %x", id)
			}
		}()
	}
	if len(privIDs) != 1 || len(privIDs[0]) != 16 {
		return fmt.Errorf("expected one 16-byte private key UUID, got %x", privIDs)
	}
	privID := crypto4a.KeyID(privIDs[0])
	log.Printf("generated %s key pair: private %s, public %x", genType, privID, pubID)

	conn, err := crypto4a.Connect(ctx, crypto4a.Config{URL: url, HTTPClient: hc})
	if err != nil {
		return err
	}
	signer, err := conn.Signer(ctx, privID)
	if err != nil {
		return err
	}
	// ECDSA signs a digest; ML-DSA and Ed25519 sign the message itself.
	data, opts := msg, crypto.SignerOpts(crypto.Hash(0))
	if _, ok := signer.Public().(*ecdsa.PublicKey); ok {
		d := sha256.Sum256(msg)
		data, opts = d[:], crypto.SHA256
	}
	sig, err := signer.Sign(nil, data, opts)
	if err != nil {
		return err
	}
	log.Printf("signed %q: %d-byte signature", msg, len(sig))

	var valid bool
	switch pub := signer.Public().(type) {
	case *mldsa.PublicKey:
		valid = mldsa.Verify(pub, data, sig, nil) == nil
	case *ecdsa.PublicKey:
		valid = ecdsa.VerifyASN1(pub, data, sig)
	case ed25519.PublicKey:
		valid = ed25519.Verify(pub, data, sig)
	}
	if !valid {
		return fmt.Errorf("signature does not verify with the public key")
	}
	log.Printf("verified with the %T public key", signer.Public())
	return nil
}

func runRecite(ctx context.Context, url string) error {
	keyman := keymanpbconnect.NewKeymanClient(newHTTPClient(), url, connect.WithGRPC())
	resp, err := keyman.Recite(ctx, connect.NewRequest(&keymanpb.RequestRecite{}))
	if err != nil {
		return err
	}
	fmt.Println("Key pair generation types:")
	for _, t := range resp.Msg.GetKeyPairGenerationTypes() {
		fmt.Println(" ", t.GetLabel())
	}
	fmt.Println("Signing mechanisms:")
	for _, m := range resp.Msg.GetSigningMechanisms() {
		fmt.Println(" ", m.GetLabel())
	}
	return nil
}

func capability(c protocolpb.HsmKeyCapability) *protocolpb.HsmKeyDescriptor {
	return &protocolpb.HsmKeyDescriptor{Capabilities: []*protocolpb.HsmKeyCapabilityFlag{{Capability: c, Value: true}}}
}
