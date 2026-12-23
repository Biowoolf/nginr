FROM rust:1-bookworm
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY src ./src
RUN cargo build --release
ENTRYPOINT ["/src/target/release/nginr"]
