FROM python:3.12-slim
WORKDIR /app
COPY monitor ./monitor
RUN useradd --system app && mkdir /data && chown app /data
USER app
EXPOSE 8080 5514/udp
CMD ["python", "-m", "monitor", "--bind", "0.0.0.0", "--db", "/data/monitor.db"]
