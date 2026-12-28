# syntax=docker/dockerfile:1
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd --gid 10002 evaluator \
    && useradd --uid 10002 --gid 10002 --no-create-home --shell /usr/sbin/nologin evaluator

WORKDIR /app
COPY judge.py /app/judge.py
RUN chmod 0644 /app/judge.py

USER 10002:10002
ENTRYPOINT ["python3", "/app/judge.py"]
