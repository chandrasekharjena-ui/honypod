FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    libssl-dev libffi-dev gcc \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir opencanary

RUN mkdir -p /etc/opencanaryd /var/log/opencanary

COPY opencanary.conf /etc/opencanaryd/opencanary.conf

CMD ["opencanaryd", "--start", "--uid=nobody", "--gid=nogroup"]
