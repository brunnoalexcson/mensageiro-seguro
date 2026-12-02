FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssl \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
# Somente código. Chaves e certificados ficam no volume /ac, nunca na imagem.
COPY scripts/ ./
CMD ["sleep", "infinity"]
