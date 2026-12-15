# Base image is pinned to the linux/amd64 digest that was pulled for the lab.
# apt packages below are not hash-pinned. Pip installs use requirements/dev.lock.
FROM python:3.12-slim@sha256:4a68d3169325c47e1bafbb86425220f03fbdff6f079a419e8d39407183288217

RUN apt-get update \
    && apt-get install -y --no-install-recommends git make ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --shell /bin/bash viveka

WORKDIR /src
COPY . .
RUN pip install --no-cache-dir --require-hashes -r requirements/dev.lock \
    && pip install --no-cache-dir --no-deps --no-build-isolation . \
    && chown -R viveka:viveka /src

USER viveka
CMD ["make", "verify"]
