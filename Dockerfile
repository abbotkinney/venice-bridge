FROM rust:1.82-bookworm AS builder
WORKDIR /app
COPY Cargo.toml ./
COPY src ./src
RUN cargo build --release

FROM debian:bookworm-slim
RUN useradd --system --uid 10001 --create-home appuser \
    && apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=builder /app/target/release/venice-spectrum-manager /usr/local/bin/venice-spectrum-manager
USER appuser
ENV SPECTRUM_BIND=0.0.0.0
ENV SPECTRUM_PORT=8080
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/venice-spectrum-manager"]
