# The verified release archive contains a generic Linux AMD64 executable.
FROM gcr.io/distroless/base-debian12:nonroot@sha256:7f0c72cd138b442ae0deeb69c08b1acf5525439ba251a49ad93c320a061567e5
LABEL org.opencontainers.image.source="https://github.com/dymoo/veriprox"
COPY --chmod=0555 target/release/veriprox-linux-x86_64/veriprox /usr/local/bin/veriprox
COPY target/release/veriprox-linux-x86_64/licenses/ /usr/share/doc/veriprox/licenses/
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/veriprox"]
