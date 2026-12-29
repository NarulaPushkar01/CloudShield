"""Consume high-severity alert references and schedule only pre-authorized policies."""
import os,sys,json
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from kafka import KafkaConsumer
from dashboard.api.src.main import create_app
from dashboard.api.src.services.soar import schedule
app=create_app(worker_enabled=False)
c=KafkaConsumer('siem.alerts',bootstrap_servers=os.getenv('KAFKA_BOOTSTRAP_SERVERS','kafka:9092'),group_id='cloudshield-soar',enable_auto_commit=False,auto_offset_reset='earliest',max_poll_records=1,value_deserializer=lambda v:json.loads(v))
try:
    for message in c:
        schedule(app.state.store,app.state.mode,message.value['tenant'],message.value['alert_id']);c.commit()
finally:c.close()
