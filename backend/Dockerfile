# Base images are pinned by digest; Dependabot's docker ecosystem keeps them current.
FROM python:3.14.10-slim@sha256:f57c4c23b985d95deea5bc5249e2f9c8a512b4cc9d5d3fd31900cbd2f5f0a604
WORKDIR /app

# Dependencies come from uv.lock, the versions the tests ran against, never a
# fresh resolve of pyproject.toml's ranges. They go into the image's own Python
# (UV_PROJECT_ENVIRONMENT), without the dev group; the app runs from /app.
ENV UV_PROJECT_ENVIRONMENT=/usr/local \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_NO_CACHE=1

COPY pyproject.toml uv.lock ./
# uv comes from its own image, pinned by digest, and is mounted only for this
# step, so it never lands in the final image. git fetches py-identity-model,
# pinned to a commit (pyproject.toml); it is removed again in the same layer.
RUN --mount=from=ghcr.io/astral-sh/uv:0.12.5@sha256:e85be844203885286c60ffad8a858d48afb6c5a5c237ca0e67f12e74b8f174b1,source=/uv,target=/usr/local/bin/uv \
    apt-get update \
    && apt-get install -y --no-install-recommends git \
    && uv sync --locked --no-dev --no-install-project \
    && apt-get purge -y --auto-remove git \
    && rm -rf /var/lib/apt/lists/*

COPY . .

RUN adduser --disabled-password --no-create-home appuser
USER appuser

EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
