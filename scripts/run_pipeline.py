"""Single lab detector process. Broker offsets commit only after durable processing."""
import sys,os,json,time,logging
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from kafka import KafkaConsumer,KafkaProducer
from redis import Redis
from dashboard.api.src.main import create_app
from dashboard.api.src.services.pipeline import initialize,dispatch,consume
from dashboard.api.src.services.sequences import Sequences
logging.basicConfig(level=logging.INFO)
app=create_app(worker_enabled=False);ops=app.state.operations;initialize(ops.store)
producer=KafkaProducer(bootstrap_servers=os.getenv('KAFKA_BOOTSTRAP_SERVERS','kafka:9092'),acks='all',enable_idempotence=True,value_serializer=lambda v:json.dumps(v).encode())
consumer=KafkaConsumer('siem.logs.normalized',bootstrap_servers=os.getenv('KAFKA_BOOTSTRAP_SERVERS','kafka:9092'),group_id='cloudshield-detector',enable_auto_commit=False,auto_offset_reset='earliest',max_poll_records=1,value_deserializer=lambda v:json.loads(v))
sequences=Sequences(ops.store,Redis.from_url(os.getenv('REDIS_URL','redis://redis:6379/0'),socket_timeout=5,socket_connect_timeout=5))
try:
    while True:
        try:
            dispatch(ops.store,producer)
            for records in consumer.poll(timeout_ms=1000).values():
                for record in records:
                    consume(ops,record.value,sequences,producer);consumer.commit()
        except Exception:
            logging.exception('Pipeline halted without committing failed work. Restart after dependency recovery.');raise
finally:consumer.close();producer.close()
