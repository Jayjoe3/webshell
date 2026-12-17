# --- Stage 1: Build native dependencies (node-pty) ---
FROM node:22-bookworm-slim AS builder

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    make \
    g++ \
    && rm -rf /var/lib/apt/lists/*

COPY package.json package-lock.json* ./
RUN npm ci --omit=dev 2>/dev/null || npm install --omit=dev

# --- Stage 2: Runtime image ---
FROM node:22-bookworm-slim AS runtime

WORKDIR /app

ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=3000

COPY --from=builder /app/node_modules ./node_modules
COPY package.json server.js ./

EXPOSE 3000

# Pass --username and --password when running the container
ENTRYPOINT ["node", "/app/server.js"]
CMD ["--host", "0.0.0.0", "--port", "3000", "--username", "d30", "--password", "district30's-secret"]
