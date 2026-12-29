FROM python:3.13-slim
WORKDIR /app
COPY pyproject.toml ./
COPY src ./src
RUN pip install --no-cache-dir . && useradd --system --uid 10001 exporter
USER 10001
EXPOSE 9877 5514/udp 5514/tcp
HEALTHCHECK --interval=30s --timeout=5s \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:9877/metrics', timeout=4)"]
ENTRYPOINT ["vrops-health"]
CMD ["--config", "/etc/vrops-health/config.yml"]
