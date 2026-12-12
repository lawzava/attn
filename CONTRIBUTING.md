# Contributing

Use the Go version in [go.mod](go.mod). Run `go run . demo` for a disposable
inbox. Use synthetic data for fixtures, screenshots and reports. Never include
your own database, environment files, private links or credentials.
Report vulnerabilities [privately](SECURITY.md).

Keep pull requests focused. Describe the problem, expected behavior and
how you verified the change. Add regression tests for behavior changes
and update the relevant guides. Format changed Go files with `gofmt`.

```sh
go vet ./...
go test -race -count=1 ./...
docker build .
```

See [CI](.github/workflows/ci.yml) for lint, vulnerability and image checks.
Changes to build inputs may also require updating `.dockerignore` and
`Dockerfile`. Contributions are under the [MIT license](LICENSE).
