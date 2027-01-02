# syntax=docker/dockerfile:1
ARG GOLANG_IMAGE
FROM --platform=$BUILDPLATFORM ${GOLANG_IMAGE} AS build
ARG TARGETOS TARGETARCH VERSION=0.0.0-dev
# TAGS=devhandlers ajoute diagnostic.ping : image de développement uniquement (ADR-020).
ARG TAGS=""
WORKDIR /src
COPY agent/go.mod agent/go.sum ./
RUN --mount=type=secret,id=proxy_ca,required=false \
    if [ -s /run/secrets/proxy_ca ]; then export SSL_CERT_FILE=/run/secrets/proxy_ca; fi; go mod download
COPY agent/ ./
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -tags "$TAGS" -ldflags "-s -w -X main.version=$VERSION" -o /out/ ./cmd/... \
    && mkdir -p /out/state

# Le publicateur a sa propre image : le programme qui écrit dans Git n'est pas dans celle de l'agent, et inversement (ADR-036).
FROM scratch AS publisher
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/guardian-publisher /usr/local/bin/
COPY --from=build --chown=10001:10001 --chmod=0700 /out/state /var/lib/guardian-agent
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/guardian-publisher"]
CMD ["run", "--config", "/etc/guardian/publisher.yaml"]

FROM scratch AS agent
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/guardian-agent /out/guardian-cli /usr/local/bin/
COPY --from=build --chown=10001:10001 --chmod=0700 /out/state /var/lib/guardian-agent
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/guardian-agent"]
CMD ["run", "--config", "/etc/guardian/agent.yaml"]
