# Base images are pinned by digest; Dependabot's docker ecosystem keeps them current.
FROM node:26.14.0-alpine@sha256:454d0b047f8c94058fee4e5c4c05c6ff84eb61989321c334cbb6f343f295a9eb AS build
WORKDIR /app
COPY package.json package-lock.json ./
# npm ci installs exactly what package-lock.json pins, integrity-checked.
RUN npm ci
COPY . .
ARG VITE_DESCOPE_PROJECT_ID
# Provider-neutral OIDC settings (see frontend/.env.example). No default:
# an arg that is not passed stays unset, so a value in frontend/.env still
# applies (Vite lets any set variable, even an empty one, override .env).
# All unset, the SPA falls back to VITE_DESCOPE_* for login.
ARG VITE_OIDC_AUTHORITY
ARG VITE_OIDC_CLIENT_ID
ARG VITE_OIDC_SCOPE
ARG VITE_OIDC_REDIRECT_URI
# VITE_API_BASE_URL is the absolute base URL the browser uses to call
# the API. Empty string (the default) means the frontend uses relative
# `/api/...` URLs and nginx's `/api/` proxy forwards them to the backend
# (standalone mode). In gateway mode the docker-compose.gateway.yml
# override sets this to http://localhost:8080 so the browser hits Tyk
# directly. Vite inlines this value at build time as a string literal,
# so switching modes requires a rebuild — `make dev-gateway` and CI's
# `make test-integration-gateway` both pass `--build` for that reason.
ARG VITE_API_BASE_URL=""
RUN npm run build

FROM nginxinc/nginx-unprivileged:alpine@sha256:b5047b9b76845eac124358373c6852377c52e4b05834a47647e955dd91cb8f1e
COPY --from=build /app/dist /usr/share/nginx/html
COPY nginx.conf /etc/nginx/conf.d/default.conf
EXPOSE 8080
