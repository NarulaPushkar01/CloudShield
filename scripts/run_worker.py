"""Run one dedicated worker on the same host/database as the API."""
import os
import signal
import sys
import time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from dashboard.api.src.main import create_app
from dashboard.api.src.services.jobs import Worker
app=create_app(worker_enabled=False)
worker=Worker(app.state.store,app.state.mode);worker.operations=app.state.operations
worker.start()
running=True
def stop(*_):
    global running
    running=False
signal.signal(signal.SIGINT,stop);signal.signal(signal.SIGTERM,stop)
try:
    while running:time.sleep(.5)
finally:worker.stop()
