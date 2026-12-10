FROM node:22-alpine AS builder
WORKDIR /app

COPY package.json ./
RUN npm install --include=dev

COPY tsconfig.app.json tsconfig.node.json vite.config.ts index.html ./
COPY src ./src

ARG VITE_TLS_ENABLED=true
ARG VITE_USE_PROXY=true
ENV VITE_TLS_ENABLED=${VITE_TLS_ENABLED}
ENV VITE_USE_PROXY=${VITE_USE_PROXY}

RUN npm run build

FROM nginx:1.27-alpine AS runner
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=builder /app/dist /usr/share/nginx/html

EXPOSE 5175
CMD ["nginx", "-g", "daemon off;"]
