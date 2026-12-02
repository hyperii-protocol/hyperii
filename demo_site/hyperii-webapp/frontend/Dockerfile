FROM node:22-alpine AS builder
WORKDIR /app

ENV NODE_OPTIONS="--dns-result-order=ipv4first"
ARG VITE_USE_PROXY=true
ENV VITE_USE_PROXY=${VITE_USE_PROXY}

COPY . ./
RUN if [ ! -f dist/index.html ]; then npm install --include=dev --no-audit --no-fund && npm run build; fi

FROM nginx:1.27-alpine AS runner
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=builder /app/dist /usr/share/nginx/html

EXPOSE 5176
CMD ["nginx", "-g", "daemon off;"]
