import os
from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    # Kafka Topics
    KAFKA_BOOTSTRAP_SERVERS: str = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
    KAFKA_TOPIC_RAW: str = "siem.logs.raw"
    KAFKA_TOPIC_NORMALIZED: str = "siem.logs.normalized"
    KAFKA_TOPIC_ALERTS: str = "siem.alerts"

    # Elasticsearch
    ELASTICSEARCH_HOST: str = os.getenv("ELASTICSEARCH_HOST", "http://localhost:9200")
    ES_INDEX_LOGS: str = "siem-logs"
    ES_INDEX_ALERTS: str = "siem-alerts"

    # Redis
    REDIS_HOST: str = os.getenv("REDIS_HOST", "localhost")
    REDIS_PORT: int = int(os.getenv("REDIS_PORT", 6379))

settings = Settings()
