FROM rust:1-bookworm
RUN cargo install cargo-geiger --locked
WORKDIR /src
ENTRYPOINT ["cargo", "geiger"]
