# syntax=docker/dockerfile:1
ARG NODE_IMAGE
ARG NGINX_IMAGE
FROM --platform=$BUILDPLATFORM ${NODE_IMAGE} AS build
WORKDIR /src
ENV npm_config_store_dir=/pnpm-store CI=1
COPY package.json pnpm-workspace.yaml pnpm-lock.yaml ./
COPY contracts/package.json contracts/
COPY frontend/package.json frontend/
RUN --mount=type=secret,id=proxy_ca,required=false \
    if [ -s /run/secrets/proxy_ca ]; then export NODE_EXTRA_CA_CERTS=/run/secrets/proxy_ca; fi; \
    npx --yes pnpm@10.28.0 install --frozen-lockfile --filter @appguardian/frontend
COPY frontend/ frontend/
RUN cd frontend && node_modules/.bin/vue-tsc --noEmit && node_modules/.bin/vite build

FROM ${NGINX_IMAGE}
COPY deploy/images/web/nginx.conf /etc/nginx/nginx.conf
COPY deploy/images/web/no-trusted-proxy.conf /etc/nginx/trusted/proxy.conf
COPY --from=build /src/frontend/dist /usr/share/nginx/html
USER 101:101
EXPOSE 8080
