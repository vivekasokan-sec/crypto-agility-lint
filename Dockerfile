# Base image is pinned to the linux/amd64 digest that was pulled for the lab.
# apt packages below are not hash-pinned. Pip installs use requirements/dev.lock.
FROM python:3.15-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d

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
