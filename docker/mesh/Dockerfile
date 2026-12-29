# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

# build context is the repo root. MESH_VER must match settings.py.

FROM node:24-bookworm-slim
LABEL org.opencontainers.image.licenses="FSL-1.1-ALv2" \
      org.opencontainers.image.source="https://github.com/RiDDiX/ulrmm"
ARG MESH_VER=1.3.3
ENV NODE_ENV=production
RUN apt-get update && apt-get install -y --no-install-recommends jq && rm -rf /var/lib/apt/lists/*
WORKDIR /meshcentral
RUN --mount=type=bind,source=riddix/scripts/install_lib.sh,target=/tmp/install_lib.sh \
  bash -c '. /tmp/install_lib.sh && mesh_package_json "$MESH_VER"' >package.json \
  && npm install && npm cache clean --force \
  && mkdir -p meshcentral-data && chown -R node:node /meshcentral
COPY LICENSE.md NOTICE.md THIRD_PARTY_NOTICES.md /usr/share/doc/ulrmm/
COPY --chmod=0755 docker/mesh/entrypoint.sh /entrypoint.sh
USER node
EXPOSE 4430
ENTRYPOINT ["/entrypoint.sh"]
