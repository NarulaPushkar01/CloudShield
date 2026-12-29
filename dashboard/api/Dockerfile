FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY dashboard/api/requirements.lock.txt /app/requirements.txt
RUN pip install --no-cache-dir -r requirements.txt && useradd -u 10001 -m cloudshield
COPY shared /app/shared
COPY detection /app/detection
COPY dashboard/api /app/dashboard/api
COPY scripts /app/scripts
RUN mkdir /data && chown -R cloudshield:cloudshield /data /app
USER cloudshield
ENV CLOUDSHIELD_DB=/data/cloudshield.db
EXPOSE 8000
CMD ["uvicorn", "dashboard.api.src.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--no-proxy-headers"]
