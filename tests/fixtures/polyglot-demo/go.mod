module github.com/acme/polyglot-demo

go 1.23

require github.com/acme/internal-crypto v0.2.0

replace github.com/acme/internal-crypto => ./services/crypto
