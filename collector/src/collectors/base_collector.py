from abc import ABC, abstractmethod
from typing import List, Dict, Any

class BaseCollector(ABC):
    """Abstract base class for all log collectors"""
    
    @abstractmethod
    def collect(self) -> List[Dict[str, Any]]:
        """Fetch logs from source (S3, CloudWatch, Syslog socket, etc.)"""
        pass
