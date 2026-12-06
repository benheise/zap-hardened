# Test target for ci/smoke-test.sh only; never published.
ARG GO_IMAGE=cgr.dev/chainguard/go:latest
ARG STATIC_IMAGE=cgr.dev/chainguard/static:latest

FROM ${GO_IMAGE} AS build
ENV CGO_ENABLED=0
COPY . /src
WORKDIR /src
RUN go vet ./... && go build -trimpath -ldflags="-s -w" -o /out/target .

FROM ${STATIC_IMAGE}
COPY --from=build /out/target /target
EXPOSE 8080 8443 8444 8445 8446 9443
ENTRYPOINT ["/target"]
