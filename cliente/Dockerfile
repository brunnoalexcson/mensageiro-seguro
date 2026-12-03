FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssl curl \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
# Somente código. As chaves de cada usuário ficam no volume /dados/<usuario>.
COPY *.py ./
COPY testes/ ./testes/
COPY tests/ ./tests/
CMD ["sleep", "infinity"]
