# Multi-stage minimal container image for Nero Wire (unprivileged non-root runtime)
FROM rust:1.83-bookworm AS rust-builder
WORKDIR /src
COPY . .
RUN cargo build --release -p wire-cli -p wire-nethelper

FROM node:22-bookworm-slim AS web-builder
WORKDIR /web
COPY apps/web/package*.json ./
RUN npm install
COPY apps/web/ ./
RUN npm run build

FROM debian:bookworm-slim
RUN useradd -m -u 10001 nerowire
WORKDIR /app
COPY --from=rust-builder /src/target/release/nerowire /usr/local/bin/nerowire
COPY --from=rust-builder /src/target/release/wire-nethelper /usr/local/bin/wire-nethelper
COPY --from=web-builder /web/dist /app/web
COPY templates /app/templates
COPY scenarios /app/scenarios
USER nerowire
EXPOSE 7878
ENTRYPOINT ["nerowire", "server", "--web-dir", "/app/web", "--templates-dir", "/app/templates"]
CMD ["--bind", "127.0.0.1:7878"]
