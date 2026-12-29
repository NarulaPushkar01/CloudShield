import json
from datetime import datetime,timezone
from pathlib import Path
from unittest.mock import patch
import pytest
from collector.agent import collect_once,journal_event


def test_collector_checkpoint_retry_and_partial_record(tmp_path):
    source=tmp_path/'events.jsonl'; checkpoint=tmp_path/'checkpoint.json'; dead=tmp_path/'dead.jsonl'
    source.write_text('{"id":"a"}\n{"id":"incomplete"')
    with patch('collector.agent.send',side_effect=OSError('offline')):
        with pytest.raises(OSError):collect_once(source,checkpoint,dead,'http://localhost','token')
    assert not checkpoint.exists()
    with patch('collector.agent.send',return_value={'durable':True,'errors':[]}) as send:
        collect_once(source,checkpoint,dead,'http://localhost','token')
        assert send.call_args.args[2]==[{'id':'a'}]
    assert json.loads(checkpoint.read_text())['offset']==len('{"id":"a"}\n')
    with source.open('a') as f:f.write('}\n')
    with patch('collector.agent.send',return_value={'durable':True,'errors':[]}) as send:
        collect_once(source,checkpoint,dead,'http://localhost','token')
        assert send.call_args.args[2]==[{'id':'incomplete'}]


def test_collector_rejects_saved_to_dead_letter(tmp_path):
    source=tmp_path/'events.jsonl';source.write_text('bad json\n{"id":"a"}\n')
    with patch('collector.agent.send',return_value={'durable':True,'errors':[{'index':0,'error':'Missing timestamp'}]}) as send:
        collect_once(source,tmp_path/'c.json',tmp_path/'dead.jsonl','http://localhost','token')
        assert send.call_args.args[3]==1
    assert len((tmp_path/'dead.jsonl').read_text().splitlines())==2


def test_journal_normalization_is_deterministic_and_evidence_retained():
    raw={'__REALTIME_TIMESTAMP':'1794825600000000','__CURSOR':'stable-journal-cursor','SYSLOG_IDENTIFIER':'sshd','_HOSTNAME':'lab','MESSAGE':'Failed password for invalid user root from 198.51.100.25 port 4455 ssh2'}
    a=journal_event(raw);b=journal_event(raw)
    assert a==b and a['event']['action']=='ssh_login' and a['event']['outcome']=='failure'
    assert a['source']['ip']=='198.51.100.25' and a['user']['name']=='root' and a['journal']==raw
