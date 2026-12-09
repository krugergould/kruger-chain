# kruger-chain server image. Zero runtime dependencies, so there is no install step.
#
# BUILD
#   docker build -t kruger-chain .
#
# FIRST RUN, once per volume: create the ledger. The server REFUSES to start on a missing or empty /data (so a wrong volume or
# path can never silently start a fresh ledger). This prints the ledger id; keep it, clients pin it with --ledger.
#   docker volume create kruger-data
#   docker run --rm -v kruger-data:/data --entrypoint node kruger-chain bin/kruger.js init --data-dir /data
#
# EVERY RUN: serve it. Paste this as it is (the shell variables come from your environment; nothing here is commented
# after a backslash). Get the actor id with `kruger actor --keystore <file>` (no passphrase needed).
#   export KRUGER_ADMIN_TOKEN="$(cat /path/to/admin-token)"
#   export KRUGER_ALLOWED_ACTORS="<actorHex>[,<actorHex>...]"
#   docker run -d --name kruger \
#     -e KRUGER_ADMIN_TOKEN -e KRUGER_ALLOWED_ACTORS \
#     -v kruger-data:/data -p 127.0.0.1:8080:8080 \
#     --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
#     kruger-chain
# (`-e NAME` with no value passes the variable through from your shell, so the token is not typed into the command or your shell
# history. Or use an orchestrator secret.)
#
# OPERATE (the container inherits the token, so no flags are needed for it):
#   docker exec kruger node bin/kruger.js seal   --server http://127.0.0.1:8080
#   docker exec kruger node bin/kruger.js status --server http://127.0.0.1:8080
#   docker exec kruger node bin/kruger.js backup --data-dir /data --out /tmp/backup-1     # safe while serving; copy it out with docker cp
# The container never holds author keys: the application host needs the keystore and its passphrase.
#
# SECRETS: the admin token (KRUGER_ADMIN_TOKEN, 16+ chars) MUST be supplied at run time via the
# environment or an orchestrator secret. It is never baked into the image and the CLI refuses to
# take it from a command-line flag. Do not put it in a Dockerfile ENV/ARG line.
#
# ALLOWED ACTORS: the server refuses to start without an allowlist. Provide it with the KRUGER_ALLOWED_ACTORS environment
# variable (comma-separated 64-char lowercase hex actor ids) or with --allow <actorHex> arguments after the image name.
# The default CMD deliberately does NOT pass --open-registration (that would let anyone append and fill the disk). If you
# really want an open server, override CMD with: --port 8080 --init --open-registration (the default CMD has no --init: a first
# run on an empty volume is refused until you run `init` above).
#
# The server speaks plain HTTP. Put a TLS-terminating reverse proxy in front of it and publish the
# port only on a trusted interface (as above, 127.0.0.1) unless you know what you are doing.
# PRODUCTION: pin the base image by digest (FROM node:22-alpine@sha256:<digest>) so builds are reproducible and a moved tag
# cannot change what you run. The digest is deliberately not hard-coded here; look it up for your build and update it regularly.
FROM node:22-alpine

# tini runs as PID 1: it forwards SIGTERM/SIGINT to node and reaps zombies, so `docker stop` shuts the server down cleanly
# (the lock file is released). Even after `kill -9` or a crash the next start takes over a lock whose holder is dead.
RUN apk add --no-cache tini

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

ENTRYPOINT ["/sbin/tini", "--", "node", "bin/kruger.js", "serve", "--data-dir", "/data", "--host", "0.0.0.0"]
# Override CMD for extra flags (keep --port in sync with HEALTHCHECK/EXPOSE), e.g.
#   --port 8080 --allow <actorHex> --auto-seal-ms 60000 --trust-proxy
# or set KRUGER_ALLOWED_ACTORS and keep the default.
CMD ["--port", "8080"]
