ARG BUILDERIMAGE="golang:1.26-bookworm"
# Use distroless as minimal base image to package the manager binary
# Refer to https://github.com/GoogleContainerTools/distroless for more details
ARG BASEIMAGE="gcr.io/distroless/static-debian12:nonroot"

# BUILDPLATFORM and TARGET* are set automatically by BuildKit (do not give
# them defaults). The builder stage always runs natively on the build
# platform and cross-compiles for the target platform, so no QEMU is needed.
FROM --platform=$BUILDPLATFORM $BUILDERIMAGE AS builder

WORKDIR /go/src/github.com/umbrella-associates/opa-spicedb

# Download modules in a separate layer before any target-specific setting,
# so it is shared by all platforms and cached until go.mod/go.sum change.
COPY go.mod go.sum ./
RUN go mod download

ARG TARGETPLATFORM
ARG TARGETOS
ARG TARGETARCH
ARG TARGETVARIANT=""
ARG LDFLAGS
ARG BUILDKIT_SBOM_SCAN_STAGE=true

ENV GO111MODULE=on \
    CGO_ENABLED=0 \
    GOOS=${TARGETOS} \
    GOARCH=${TARGETARCH} \
    GOARM=${TARGETVARIANT}

COPY . .

#RUN go build -mod vendor -a -ldflags "${LDFLAGS}" -o manager
RUN go build -trimpath -ldflags "${LDFLAGS}" -o opa-spicedb

FROM $BASEIMAGE

WORKDIR /
COPY --from=builder /go/src/github.com/umbrella-associates/opa-spicedb/opa-spicedb .
USER 65532:65532
ENTRYPOINT ["/opa-spicedb"]
