# atto-server: the full Atto platform (API + background crawler).
#   docker build -t atto .
#   docker run -p 8787:8787 -v atto-data:/data atto
ARG NODE_IMAGE=node:22-slim
FROM ${NODE_IMAGE}

WORKDIR /app
COPY package.json package-lock.json ./
COPY packages/atto-verify ./packages/atto-verify
COPY apps/server ./apps/server
RUN npm ci --omit=dev --ignore-scripts \
 && rm -rf packages/atto-verify/test apps/server/test \
 && mkdir -p /data && chown node:node /data

ENV NODE_ENV=production \
    ATTO_DATA_DIR=/data \
    ATTO_HOST=0.0.0.0 \
    PORT=8787
VOLUME /data
EXPOSE 8787
USER node
HEALTHCHECK --interval=30s --timeout=5s CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||8787)+'/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "apps/server/bin/atto-server.js", "start"]
