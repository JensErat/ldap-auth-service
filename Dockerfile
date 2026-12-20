# syntax=docker/dockerfile:1.29.0@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# Base images are pinned to a full version tag (including the patch) plus a
# digest; Renovate updates both.

FROM --platform=$BUILDPLATFORM golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS builder

WORKDIR /src

# Download modules first so the layer is cached across source changes.
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download

COPY . .

ARG VERSION=dev
ARG REVISION=unknown
ARG TARGETOS
ARG TARGETARCH

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 \
    GOOS=${TARGETOS} \
    GOARCH=${TARGETARCH} \
    go build -trimpath \
      -ldflags "-s -w \
        -X github.com/JensErat/ldap-auth-service/internal/version.Version=${VERSION} \
        -X github.com/JensErat/ldap-auth-service/internal/version.Revision=${REVISION}" \
      -o /out/ldap-auth-service ./cmd/ldap-auth-service

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

ARG VERSION=dev
ARG REVISION=unknown

LABEL org.opencontainers.image.title="ldap-auth-service" \
      org.opencontainers.image.description="Minimal Go LDAP authentication service for forward auth" \
      org.opencontainers.image.source="https://github.com/JensErat/ldap-auth-service" \
      org.opencontainers.image.url="https://github.com/JensErat/ldap-auth-service" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

COPY --from=builder /out/ldap-auth-service /ldap-auth-service

USER nonroot:nonroot

EXPOSE 8080 9090

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["/ldap-auth-service", "healthcheck"]

ENTRYPOINT ["/ldap-auth-service"]
CMD ["serve"]
