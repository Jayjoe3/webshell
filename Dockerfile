# --- Stage 1: Build native dependencies (node-pty) ---
FROM node:22-bookworm-slim AS builder

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    make \
    g++ \
    && rm -rf /var/lib/apt/lists/*

COPY package.json package-lock.json* ./
RUN if [ -f package-lock.json ]; then npm ci --omit=dev; else npm install --omit=dev; fi

# --- Stage 2: Runtime image ---
FROM node:22-bookworm-slim AS runtime

WORKDIR /app

ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=8080

COPY --from=builder /app/node_modules ./node_modules
COPY package.json server.js ./

EXPOSE 8080

ENTRYPOINT ["node", "/app/server.js"]
CMD ["--host", "0.0.0.0", "--port", "8080", "--username", "d30", "--password", "district30's-secret"]
