FROM node:20-alpine AS base

# Security: run as non-root user
# Buffer overflow protection: Alpine uses musl libc which has stack canaries enabled
RUN addgroup -g 1001 -S nodegroup && \
    adduser -u 1001 -S nodeuser -G nodegroup

WORKDIR /app

# Install dependencies first (layer caching)
COPY package*.json ./

# ── PRODUCTION BUILD ──────────────────────────────────────────────
FROM base AS production

ENV NODE_ENV=production

# Install production deps only
RUN npm ci --only=production && \
    npm cache clean --force

# Copy source
COPY src/ ./src/

# Security: ensure node_modules isn't writable by app
RUN chown -R nodeuser:nodegroup /app
USER nodeuser

# Expose only needed port
EXPOSE 3000

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=3 \
  CMD wget -qO- http://localhost:3000/health || exit 1

CMD ["node", "src/server.js"]

# ── DEVELOPMENT BUILD ─────────────────────────────────────────────
FROM base AS development

ENV NODE_ENV=development

RUN npm install

COPY src/ ./src/

RUN chown -R nodeuser:nodegroup /app
USER nodeuser

EXPOSE 3000

CMD ["npm", "run", "dev"]
