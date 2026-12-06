# Multi-stage build for the Railway HTTP smoke-test service.
FROM rust:1-bookworm AS builder
WORKDIR /app
COPY . .
RUN cargo generate-lockfile && cargo build --release --locked --bin venice-bridge-api

FROM debian:bookworm-slim
RUN useradd --system --uid 10001 --create-home venice
COPY --from=builder /app/target/release/venice-bridge-api /usr/local/bin/venice-bridge-api
USER venice
ENV PORT=8080
EXPOSE 8080
CMD ["/usr/local/bin/venice-bridge-api"]
