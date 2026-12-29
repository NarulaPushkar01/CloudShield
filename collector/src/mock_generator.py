import time
import random
import uuid
from datetime import datetime
from typing import Dict, Any, Generator, List

class AttackSimulator:
    """
    Simulates realistic cloud security logs:
    - Benign regular activity
    - SSH / Console Brute Force attacks
    - IAM Privilege Escalation
    - Unauthorized S3 Data Exfiltration
    - Insecure Security Group opening (Port 22/3389 to 0.0.0.0/0)
    """

    ATTACKER_IPS = ["198.51.100.99", "203.0.113.42", "45.33.32.156"]
    BENIGN_IPS = ["10.0.1.15", "10.0.2.80", "172.16.5.12"]
    BENIGN_USERS = ["dev_alice", "admin_bob", "service_jenkins", "analyst_carol"]

    @classmethod
    def generate_benign_event(cls) -> Dict[str, Any]:
        """Generates normal cloud operations log."""
        actions = [
            ("DescribeInstances", "ec2.amazonaws.com", "management"),
            ("GetBucketAcl", "s3.amazonaws.com", "storage"),
            ("ConsoleLogin", "signin.amazonaws.com", "authentication"),
            ("AssumeRole", "sts.amazonaws.com", "iam")
        ]
        action, source_svc, cat = random.choice(actions)
        user = random.choice(cls.BENIGN_USERS)
        source_ip = random.choice(cls.BENIGN_IPS)

        return {
            "eventVersion": "1.08",
            "eventSource": source_svc,
            "eventName": action,
            "awsRegion": "us-east-1",
            "sourceIPAddress": source_ip,
            "eventTime": datetime.utcnow().isoformat() + "Z",
            "userIdentity": {
                "type": "IAMUser",
                "userName": user,
                "arn": f"arn:aws:iam::123456789012:user/{user}"
            },
            "responseElements": {"status": "Success"} if action != "ConsoleLogin" else {"ConsoleLogin": "Success"},
            "simulated_tag": "BENIGN"
        }

    @classmethod
    def generate_brute_force_batch(cls, target_user: str = "root_admin", count: int = 6) -> List[Dict[str, Any]]:
        """Generates a burst of failed login attempts from a single attacker IP."""
        attacker_ip = random.choice(cls.ATTACKER_IPS)
        batch = []
        for i in range(count):
            batch.append({
                "eventVersion": "1.08",
                "eventSource": "signin.amazonaws.com",
                "eventName": "ConsoleLogin",
                "awsRegion": "us-east-1",
                "sourceIPAddress": attacker_ip,
                "eventTime": datetime.utcnow().isoformat() + "Z",
                "userIdentity": {
                    "type": "IAMUser",
                    "userName": target_user,
                    "arn": f"arn:aws:iam::123456789012:user/{target_user}"
                },
                "errorMessage": "Failed authentication",
                "responseElements": {"ConsoleLogin": "Failure"},
                "simulated_tag": "ATTACK_BRUTE_FORCE"
            })
        return batch

    @classmethod
    def generate_iam_escalation(cls) -> Dict[str, Any]:
        """Generates suspicious IAM user creation and admin policy attachment."""
        attacker_ip = random.choice(cls.ATTACKER_IPS)
        return {
            "eventVersion": "1.08",
            "eventSource": "iam.amazonaws.com",
            "eventName": "AttachUserPolicy",
            "awsRegion": "us-east-1",
            "sourceIPAddress": attacker_ip,
            "eventTime": datetime.utcnow().isoformat() + "Z",
            "userIdentity": {
                "type": "IAMUser",
                "userName": "compromised_temp_user",
                "arn": "arn:aws:iam::123456789012:user/compromised_temp_user"
            },
            "requestParameters": {
                "userName": "backdoor_admin",
                "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"
            },
            "responseElements": {"status": "Success"},
            "simulated_tag": "ATTACK_PRIVILEGE_ESCALATION"
        }

    @classmethod
    def generate_exfiltration_event(cls) -> Dict[str, Any]:
        """Generates suspicious mass data download from sensitive S3 bucket."""
        attacker_ip = random.choice(cls.ATTACKER_IPS)
        return {
            "eventVersion": "1.08",
            "eventSource": "s3.amazonaws.com",
            "eventName": "GetObject",
            "awsRegion": "us-east-1",
            "sourceIPAddress": attacker_ip,
            "eventTime": datetime.utcnow().isoformat() + "Z",
            "userIdentity": {
                "type": "IAMUser",
                "userName": "compromised_app_key"
            },
            "requestParameters": {
                "bucketName": "production-customer-pii-vault",
                "key": f"financial_records_2026_{uuid.uuid4().hex[:6]}.csv"
            },
            "simulated_tag": "ATTACK_EXFILTRATION"
        }

    @classmethod
    def stream_logs(cls, total_events: int = 15, delay_seconds: float = 0.5) -> Generator[Dict[str, Any], None, None]:
        """Streams a mix of benign logs interspersed with attack patterns."""
        count = 0
        while count < total_events:
            # 70% chance benign, 30% attack pattern
            roll = random.random()
            if roll < 0.65:
                yield cls.generate_benign_event()
                count += 1
            elif roll < 0.85:
                # Inject brute force burst
                burst = cls.generate_brute_force_batch(count=3)
                for ev in burst:
                    yield ev
                    count += 1
                    time.sleep(0.1)
            else:
                yield cls.generate_iam_escalation()
                count += 1

            time.sleep(delay_seconds)

if __name__ == "__main__":
    print("[INFO] Starting AttackSimulator demonstration...")
    for idx, event in enumerate(AttackSimulator.stream_logs(total_events=6, delay_seconds=0.3), start=1):
        print(f"[{idx}] Tag: {event.get('simulated_tag')} | Event: {event.get('eventName')} | IP: {event.get('sourceIPAddress')}")
    print("[OK] AttackSimulator ready for integration.")
