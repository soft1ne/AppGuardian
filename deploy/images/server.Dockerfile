# syntax=docker/dockerfile:1
# Toutes les bases viennent de versions.lock (voir Makefile : --build-arg).
ARG FRANKENPHP_IMAGE
ARG COMPOSER_IMAGE
ARG LIBPQ_IMAGE
ARG POSTGRES_IMAGE
FROM ${LIBPQ_IMAGE} AS libpq
FROM ${POSTGRES_IMAGE} AS pgheaders
FROM ${COMPOSER_IMAGE} AS composer

FROM ${FRANKENPHP_IMAGE} AS base
# libpq : bibliothèque et en-têtes issus des images PostgreSQL officielles épinglées (ADR-018).
COPY --from=libpq /usr/lib/*-linux-gnu/libpq.so.5 /usr/local/lib/
COPY --from=pgheaders /usr/local/include/ /tmp/pg/include/
RUN set -eux; \
    mkdir -p /tmp/pg/lib; ln -s /usr/local/lib/libpq.so.5 /tmp/pg/lib/libpq.so; ldconfig; \
    cp -r /tmp/pg/include/. /usr/local/include/; \
    docker-php-ext-configure pdo_pgsql --with-pdo-pgsql=/tmp/pg; \
    docker-php-ext-install -j"$(nproc)" pdo_pgsql pcntl; \
    rm -rf /tmp/pg; mv "$PHP_INI_DIR/php.ini-production" "$PHP_INI_DIR/php.ini"
COPY deploy/images/server/php.ini /usr/local/etc/php/conf.d/zz-pereniq.ini
WORKDIR /app

# Outils de développement : jamais livré.
FROM base AS dev
ENV PERENIQ_OPCACHE_VALIDATE=1

# Composer tourne dans son image officielle ; config.platform fixe PHP 8.4 et les extensions cibles.
FROM composer AS vendor
WORKDIR /app
ENV COMPOSER_ALLOW_SUPERUSER=1
COPY backend/composer.json backend/composer.lock ./
# proxy_ca : CA d'un proxy d'entreprise, facultative, jamais copiée dans une couche.
RUN --mount=type=secret,id=proxy_ca,required=false \
    if [ -s /run/secrets/proxy_ca ]; then export SSL_CERT_FILE=/run/secrets/proxy_ca; fi; \
    composer install --no-dev --no-scripts --no-autoloader --prefer-dist --no-interaction --no-progress
COPY backend/ ./

# ADR-020 : aucun handler factice dans l'image de production.
FROM vendor AS vendor-prod
RUN rm -rf app/Domain/Jobs/Development app/Console/Commands/Development tests database/seeders \
    && composer dump-autoload --no-dev --classmap-authoritative --no-scripts

# Démonstration locale : même code, avec diagnostic.ping et les données SYNTHETIC.
FROM vendor AS vendor-demo
RUN rm -rf tests && composer dump-autoload --no-dev --classmap-authoritative --no-scripts

FROM base AS runtime
COPY contracts/dist /contracts/dist
COPY contracts/schemas /contracts/schemas
COPY deploy/images/server/Caddyfile /etc/caddy/Caddyfile
COPY deploy/images/server/bin/ /usr/local/bin/
RUN setcap -r /usr/local/bin/frankenphp; \
    chmod 0755 /usr/local/bin/pereniq-*; \
    mkdir -p /var/lib/pereniq/artifacts; \
    chown -R 10001:10001 /var/lib/pereniq; \
    chmod 0700 /var/lib/pereniq/artifacts; \
    ln -s pereniq /var/lib/guardian # chemin des scripts de sauvegarde écrits avant le changement de nom (ADR-045)
ENV PERENIQ_OPCACHE_VALIDATE=0 PERENIQ_CONTRACTS_PATH=/contracts PERENIQ_STORAGE_PATH=/var/lib/pereniq/artifacts \
    XDG_CONFIG_HOME=/tmp/caddy XDG_DATA_HOME=/tmp/caddy
# Chaque service déclare sa propre sonde dans compose.yaml.
HEALTHCHECK NONE
EXPOSE 8080
CMD ["pereniq-http"]

FROM runtime AS demo
COPY --from=vendor-demo /app /app
RUN mkdir -p storage/framework/views storage/framework/cache/data && php artisan package:discover && chown -R 10001:10001 storage
USER 10001:10001

FROM runtime AS prod
COPY --from=vendor-prod /app /app
RUN mkdir -p storage/framework/views storage/framework/cache/data && php artisan package:discover && chown -R 10001:10001 storage
USER 10001:10001
