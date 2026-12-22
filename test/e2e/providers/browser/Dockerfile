FROM node:24-bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates chromium iproute2 libnss3-tools \
    && rm -rf /var/lib/apt/lists/*
ENV PLAYWRIGHT_NODEJS_PATH=/usr/local/bin/node
RUN --mount=type=bind,source=playwright,target=/tmp/playwright /tmp/playwright --version
COPY browser.test fixture /usr/local/bin/
