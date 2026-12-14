# syntax=docker/dockerfile:1
#
# The operator. The build context is the integrations/ directory (it needs the Go client next to it):
#   docker build -f integrations/kubernetes/Dockerfile -t openpassword-operator:0.1.0 integrations
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go/go.mod go/
COPY kubernetes/go.mod kubernetes/go.sum kubernetes/
RUN cd kubernetes && go mod download
COPY go go
COPY kubernetes kubernetes
RUN cd kubernetes && CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /operator .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /operator /operator
USER 65532:65532
ENTRYPOINT ["/operator"]
