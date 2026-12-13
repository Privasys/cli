module github.com/Privasys/cli

go 1.27.0

toolchain go1.27.4

require (
	enclave-os-mini/clients/go v0.0.0
	github.com/Privasys/enclave-os-virtual v0.0.0-20261201014944-658f424cae50
	github.com/Privasys/enclave-vaults-client/go v0.0.0
	github.com/descope/virtualwebauthn v1.0.5
	github.com/ebitengine/purego v0.10.1
	github.com/fxamacker/cbor/v2 v2.9.6
	github.com/go-webauthn/webauthn v0.17.4
	github.com/skip2/go-qrcode v0.0.0-20200617195104-da1b6568686e
	github.com/spf13/cobra v1.10.2
	github.com/zalando/go-keyring v0.2.8
	golang.org/x/sys v0.49.0
	gopkg.in/yaml.v3 v3.0.1
)

// The RA-TLS client library is a sibling checkout (the release workflow checks
// out Privasys/ra-tls-clients next to this repo). RA-TLS v2 builds on upstream Go.
replace enclave-os-mini/clients/go => ../ra-tls-clients/go

require (
	github.com/danieljoos/wincred v1.2.3 // indirect
	github.com/go-viper/mapstructure/v2 v2.5.0 // indirect
	github.com/go-webauthn/x v0.2.6 // indirect
	github.com/godbus/dbus/v5 v5.2.2 // indirect
	github.com/golang-jwt/jwt/v5 v5.3.1 // indirect
	github.com/google/go-tpm v0.9.8 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/inconshreveable/mousetrap v1.1.0 // indirect
	github.com/philhofer/fwd v1.2.0 // indirect
	github.com/spf13/pflag v1.0.9 // indirect
	github.com/tinylib/msgp v1.6.4 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	go.uber.org/multierr v1.11.0 // indirect
	go.uber.org/zap v1.28.0 // indirect
	golang.org/x/crypto v0.58.0 // indirect
)

replace github.com/Privasys/enclave-vaults-client/go => ../enclave-vaults-client/go
