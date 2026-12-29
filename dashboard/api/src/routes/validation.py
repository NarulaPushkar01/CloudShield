"""Compare operator-supplied lab evidence against retained endpoint detections."""
import hashlib
import uuid
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from ..services.auth import role, user
from ..services.data import stamp
from ..services.store import now


class LabRun(BaseModel):
    endpoint_id: str
    tool: Literal['MITRE Caldera', 'Atomic Red Team']
    technique: str = Field(pattern=r'^T\d{4}(\.\d{3})?$')
    rule_id: str = Field(min_length=1, max_length=100)
    start: str
    end: str
    output: str = Field(min_length=10, max_length=20000)


def router(store):
    api = APIRouter(prefix='/api/validation')

    @api.get('')
    def runs(u=Depends(user)):
        return {'items': store.list(u['tenant'], 'lab_run')}

    @api.post('', status_code=201)
    def record(p: LabRun, u=Depends(role('admin', 'analyst'))):
        endpoint = store.get(u['tenant'], 'endpoint', p.endpoint_id)
        if not endpoint:
            raise HTTPException(404, 'Endpoint not found.')
        start, end = stamp(p.start), stamp(p.end)
        if start > end:
            raise HTTPException(422, 'Start must precede end.')
        matches = [a['id'] for a in store.list(u['tenant'], 'alert')
                   if a.get('environment_id') == endpoint['environment_id']
                   and a.get('rule_id') == p.rule_id
                   and a.get('mitre_technique') == p.technique
                   and start <= stamp(a['timestamp']) <= end]
        body = p.model_dump(exclude={'output'}) | {
            'id': 'run-' + uuid.uuid4().hex, 'start': start, 'end': end,
            'recorded_at': now(), 'output_sha256': hashlib.sha256(p.output.encode()).hexdigest(),
            'alert_ids': matches, 'result': 'detection_observed' if matches else 'not_observed',
            'provenance': 'Operator-supplied lab evidence',
        }
        return store.save(u['tenant'], 'lab_run', body, u['username'], 'lab_evidence_recorded')

    return api
