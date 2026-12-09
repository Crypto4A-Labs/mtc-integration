PROTO_DIR := ../api/v5.0.1/proto
PB := github.com/Crypto4A-Labs/mtc-integration/go/pkg/pb

# The protos have no go_package option, so map each file to a Go package here.
M := Mcrypto.proto=$(PB)/cryptopb,Mprotocol.proto=$(PB)/protocolpb,Mkeyman_service.proto=$(PB)/keymanpb

.PHONY: build generate test

build:
	go build -o bin/mtc ./cmd/mtc

generate:
	rm -rf pkg/pb
	protoc -I $(PROTO_DIR) \
		--plugin=protoc-gen-go="$$(go tool -n protoc-gen-go)" \
		--plugin=protoc-gen-connect-go="$$(go tool -n protoc-gen-connect-go)" \
		--go_out=. --go_opt=module=github.com/Crypto4A-Labs/mtc-integration/go,$(M) \
		--connect-go_out=. --connect-go_opt=module=github.com/Crypto4A-Labs/mtc-integration/go,$(M) \
		crypto.proto protocol.proto keyman_service.proto

test:
	go vet ./...
	go test ./...
