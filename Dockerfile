FROM node:22-alpine
ENV NODE_ENV=production PORT=3000 DB_PATH=/data/offertrust.db STORAGE_DIR=/data/storage
WORKDIR /app
COPY package.json ./
COPY backend ./backend
COPY index.html ./
COPY assets ./assets
RUN mkdir -p /data && chown -R node:node /data /app
USER node
VOLUME /data
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:3000/api/health || exit 1
CMD ["node", "backend/src/index.js"]
