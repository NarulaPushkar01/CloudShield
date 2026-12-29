"""Host-local exclusive worker lock; never assume multiple response workers are safe."""
import os
from pathlib import Path

class WorkerLock:
    def __init__(self,path):self.path=str(path)+'.worker.lock';self.handle=None
    def acquire(self):
        self.handle=open(self.path,'a+b');self.handle.seek(0)
        try:
            if os.name=='nt':
                import msvcrt
                if Path(self.path).stat().st_size==0:self.handle.write(b'0');self.handle.flush()
                self.handle.seek(0);msvcrt.locking(self.handle.fileno(),msvcrt.LK_NBLCK,1)
            else:
                import fcntl
                fcntl.flock(self.handle,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except OSError:
            self.handle.close();self.handle=None
            raise RuntimeError('Another CloudShield response worker owns this database. Use CLOUDSHIELD_EMBEDDED_WORKER=false for API-only processes.')
    def release(self):
        if self.handle:self.handle.close();self.handle=None
