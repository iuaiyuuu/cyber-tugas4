FROM python:3.12-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends nmap nftables && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir fastapi==0.115.6 uvicorn==0.34.0 python-multipart==0.0.20 asyncssh==2.19.0 httpx==0.28.1
ENV PYTHONUNBUFFERED=1 PYTHONWARNINGS=ignore PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY akun_fiktif.json ./
COPY layanan ./layanan
COPY klien ./klien
COPY pipeline ./pipeline
COPY respons ./respons
COPY llm ./llm
