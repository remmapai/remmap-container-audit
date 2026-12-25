FROM python:latest
ENV API_KEY="sk-1234567890abcdef1234567890abcdef"
ADD https://example.com/install.tar.gz /tmp/
RUN curl -fsSL https://example.com/setup.sh | bash \
    && apt-get update && apt-get install -y sudo \
    && chmod 777 /tmp/work \
    && pip install requests --trusted-host pypi.org
COPY . .
EXPOSE 22
