FROM node:20-bookworm-slim AS builder

WORKDIR /app

COPY . .

RUN npm clean-install
RUN npm run build

FROM node:20-bookworm-slim

ENV NODE_ENV=production
ENV HOSTNAME=0.0.0.0
ENV PORT=19999
ENV DB_URI=mongodb://127.0.0.1/open5gs
ENV WEBUI_ADMIN_USERNAME=admin
ENV WEBUI_ADMIN_PASSWORD=1423

WORKDIR /app

COPY --from=builder /app .

EXPOSE 19999

CMD ["sh", "-c", "node server/ensure-secret.js && node server/ensure-admin.js && exec node server/index.js"]
