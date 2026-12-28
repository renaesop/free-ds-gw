# syntax=docker/dockerfile:1
FROM nginxinc/nginx-unprivileged:1.27-alpine

USER root
RUN mkdir -p /var/log/sut && chown 101:101 /var/log/sut && chmod 0775 /var/log/sut
COPY nginx.conf /etc/nginx/conf.d/default.conf
USER 101:101
