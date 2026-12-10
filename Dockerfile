FROM gcr.io/distroless/static:nonroot
ARG TARGETARCH
WORKDIR /
COPY --chmod=755 bin/auth-instance_linux_${TARGETARCH} /auth-instance
ENTRYPOINT ["/auth-instance"]
CMD ["help"]
