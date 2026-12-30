FROM python:3.11-slim

WORKDIR /app
RUN curl -sSL https://example.com/install.sh | sh
COPY . /app
CMD ["python", "app.py"]
