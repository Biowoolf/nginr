# cargo-audit для scripts/check-security.ps1 и scripts/analyze.ps1.
FROM rust:1-bookworm
RUN cargo install cargo-audit --locked
WORKDIR /src
ENTRYPOINT ["cargo", "audit"]
