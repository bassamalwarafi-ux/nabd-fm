FROM node:22-alpine
WORKDIR /app
COPY server ./server
COPY web ./web
ENV NODE_ENV=production DB_PATH=/data/nabd.db UPLOAD_DIR=/data/uploads WEB_DIR=/app/web
RUN mkdir -p /data && chown node:node /data
USER node
VOLUME /data
EXPOSE 8080
HEALTHCHECK CMD wget -qO- http://localhost:8080/api/health || exit 1
CMD ["node", "--disable-warning=ExperimentalWarning", "server/src/server.js"]
