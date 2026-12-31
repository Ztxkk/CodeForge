# Server with dashboard, see docs/deployment.md.

FROM node:24-trixie-slim AS dashboard
WORKDIR /build
COPY dashboard/package.json dashboard/package-lock.json ./
RUN npm ci
COPY dashboard ./
RUN npm run build

FROM rust:1-trixie AS server
WORKDIR /build
COPY . .
COPY --from=dashboard /build/dist dashboard/dist
RUN cargo build --release --locked -p codeforge-cli

FROM debian:trixie-slim
# git clones the repositories that the server analyzes.
RUN apt-get update \
    && apt-get install --yes --no-install-recommends ca-certificates git \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /data codeforge \
    && install -d -o codeforge -g codeforge /data
COPY --from=server /build/target/release/codeforge /usr/local/bin/codeforge
USER codeforge
VOLUME /data
ENV CODEFORGE_DATA=/data CODEFORGE_LISTEN=0.0.0.0:8080
EXPOSE 8080
ENTRYPOINT ["codeforge"]
CMD ["serve"]
