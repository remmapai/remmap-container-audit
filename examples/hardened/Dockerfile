FROM python:3.12.8-slim@sha256:1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef AS builder
WORKDIR /build
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

FROM python:3.12.8-slim@sha256:1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef
WORKDIR /app
RUN addgroup --system app && adduser --system --ingroup app app
COPY --from=builder /usr/local /usr/local
COPY src/ ./src/
EXPOSE 8080
USER app
HEALTHCHECK --interval=30s --timeout=3s CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health')"]
ENTRYPOINT ["python3", "-m", "app"]
