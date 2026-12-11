module github.com/ziccardi/SignBird/cli

go 1.24.0

require (
	github.com/ziccardi/SignBird/sdk/go v0.0.0
	golang.org/x/oauth2 v0.28.0
	golang.org/x/term v0.30.0
)

require (
	github.com/digitorus/pkcs7 v0.0.0-20250730155240-ffadbf3f398c // indirect
	golang.org/x/sys v0.31.0 // indirect
)

replace github.com/ziccardi/SignBird/sdk/go => ../sdk/go
