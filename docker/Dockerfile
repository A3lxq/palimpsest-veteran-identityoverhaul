FROM debian:12-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 python3-pip python3-flask python3-lxml \
        nodejs npm \
        nginx \
        openssh-server \
        iputils-ping \
        sudo \
        curl \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /opt/bot /opt/backend /srv/archive /app/static/uploads /app/data/exports

COPY docker/bot/package.json /opt/bot/package.json
RUN cd /opt/bot && npm install --omit=dev
COPY docker/bot/run_bot.js /opt/bot/run_bot.js

COPY docker/app/ /app/
COPY docker/generate_flags.py /opt/generate_flags.py
COPY docker/backend/smuggle_backend.py /opt/backend/smuggle_backend.py
COPY docker/nginx/identity-overhaul.conf /etc/nginx/nginx.conf
COPY docker/entrypoint.sh /opt/entrypoint.sh
RUN chmod +x /opt/entrypoint.sh

EXPOSE 5000 8080 22

ENTRYPOINT ["/opt/entrypoint.sh"]
