# kruger-chain server image. Zero runtime dependencies, so there is no install step.
#
#   docker build -t kruger-chain .
#   docker run -d --name kruger \
#     -e KRUGER_ADMIN_TOKEN="$(cat /path/to/admin-token)" \   # or use a secret, see below
#     -v kruger-data:/data -p 127.0.0.1:8080:8080 \
#     --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
#     kruger-chain
#
# SECRETS: the admin token (KRUGER_ADMIN_TOKEN, 16+ chars) MUST be supplied at run time via the
# environment or an orchestrator secret. It is never baked into the image and the CLI refuses to
# take it from a command-line flag. Do not put it in a Dockerfile ENV/ARG line.
#
# The server speaks plain HTTP. Put a TLS-terminating reverse proxy in front of it and publish the
# port only on a trusted interface (as above, 127.0.0.1) unless you know what you are doing.
FROM node:22-alpine

ENV NODE_ENV=production
WORKDIR /app

# Only what the CLI and server need: no tests, docs, examples or dev files.
COPY package.json ./
COPY bin ./bin
COPY src ./src

# /data is the only writable path (blocks.jsonl, pending.wal, lock). The root FS can be read-only.
RUN mkdir -p /data && chown node:node /data && chmod 700 /data
USER node
VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:8080/health').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"

ENTRYPOINT ["node", "bin/kruger.js", "serve", "--data-dir", "/data", "--host", "0.0.0.0"]
# Override the port with CMD args (keep it in sync with HEALTHCHECK/EXPOSE), e.g. --allow <actorHex> --auto-seal-ms 60000
CMD ["--port", "8080"]
