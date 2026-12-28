module github.com/acme/demo-go

go 1.23

require (
	github.com/gin-gonic/gin v1.10.0
	golang.org/x/net v0.33.0 // indirect
	github.com/acme/internal-util v0.1.0
)

replace github.com/acme/internal-util => ./internal/util
