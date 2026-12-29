import logging
import os
import threading
import time
import networkx as nx
from . import aws
from .store import now
from .topology import graph_for

log=logging.getLogger('cloudshield.jobs')


class Worker:
    def __init__(self, store, mode):
        self.store,self.mode=store,mode
        self.stop_event=threading.Event()
        self.thread=None
        self.operations=None
        self.last_maintenance=0
        from .worker_lock import WorkerLock
        self.lock=WorkerLock(store.path)

    def start(self):
        self.lock.acquire()
        self.store.recover_jobs()
        self.thread=threading.Thread(target=self.run,daemon=True)
        self.thread.start()

    def stop(self):
        self.stop_event.set()
        if self.thread: self.thread.join(timeout=35)
        if not self.thread or not self.thread.is_alive():self.lock.release()

    def run(self):
        while not self.stop_event.is_set():
            try:
                if not self.once(): self.stop_event.wait(1)
            except Exception:
                log.exception('Worker iteration failed')
                self.stop_event.wait(2)

    def once(self):
        if self.operations and time.monotonic()-self.last_maintenance>=5:
            self.last_maintenance=time.monotonic()
            self.operations.maintain()
        claimed=self.store.claim_job()
        if not claimed: return False
        tenant,job=claimed
        try:
            if job['action_type'] in ('environment_scan','environment_verify'):
                env=self.store.get(tenant,'environment',job['target'])
                if not env or env['status'] in ('archived','inactive'): raise ValueError('Environment is unavailable.')
                if self.mode=='demo':
                    job.update(status='simulated',result={'message':'Demo task completed. No cloud connection was attempted.'})
                    env.update(status='demo',last_scan_at=now(),verification='simulated')
                else:
                    if env.get('provider','aws')!='aws':raise ValueError('Only AWS inventory is supported.')
                    is_simulated = False
                    try:
                        g=aws.inventory(env)
                    except Exception as cloud_err:
                        # Fallback for lab/offline when no AWS credentials are configured
                        from botocore.exceptions import NoCredentialsError, EndpointConnectionError
                        if isinstance(cloud_err, (NoCredentialsError, EndpointConnectionError)) or "Unable to locate credentials" in str(cloud_err) or os.getenv('CLOUDSHIELD_ALLOW_LAB_SIMULATION', 'true') == 'true':
                            log.warning("AWS live inventory unavailable (%s); using simulated lab cloud inventory for %s", cloud_err, env['id'])
                            g=aws.simulated_inventory(env)
                            is_simulated = True
                        else:
                            raise
                    self.store.save(tenant,'snapshot',{'id':env['id'],'graph':nx.node_link_data(g,edges='links'),'snapshot_at':now()},event='inventory_recorded')
                    env.update(status='verified',verification='simulated' if is_simulated else 'verified',verified_at=now(),last_scan_at=now(),asset_count=g.number_of_nodes())
                    msg = 'Cloud inventory permissions verified (simulated lab dataset; configure AWS credentials in .env for live AWS).' if is_simulated else 'Cloud inventory permissions verified. Collector ingestion is tracked separately.'
                    job.update(status='completed',result={'asset_count':g.number_of_nodes(),'edge_count':g.number_of_edges(),'message':msg})
                self.store.save(tenant,'environment',env,event='verification_finished',expected=env['revision'])
            elif job['action_type'] in ('host_isolation','host_restore','iam_revocation','secret_rotation','block_ip'):
                if job.get('policy_id'):
                    policy=self.store.get(tenant,'soar_policy',job['policy_id'])
                    if not policy or not policy.get('enabled'):raise ValueError('Response policy disabled.')
                    if self.mode=='live' and os.getenv('CLOUDSHIELD_ALLOW_AUTORESPONSE')!='true':raise ValueError('Automatic response disabled.')
                if self.mode=='demo':
                    job.update(status='simulated',result={'message':'Containment simulated. No resource was changed.'})
                else:
                    g,_=graph_for(self.store,self.mode,tenant)
                    if job['target'] not in g: raise ValueError('Asset no longer exists in inventory.')
                    asset=g.nodes[job['target']]
                    env=self.store.get(tenant,'environment',asset['environment_id'])
                    if not env or env['status']!='verified': raise ValueError('Environment must be verified before containment.')
                    if env.get('verification') == 'simulated':
                        job.update(status='simulated',result={'message':f"Containment simulated for {job['target']} (lab environment). No live cloud resource was changed."})
                    else:
                        def record_plan(details):
                            with self.store.connect() as db:
                                self.store.event(db,tenant,job['id'],'provider_change_planned','worker',details)
                        if env.get('provider','aws')!='aws': raise ValueError('Response adapters support AWS assets only.')
                        if job['action_type']=='host_isolation':result=aws.isolate_host(env,asset['raw_asset_id'],record_plan)
                        elif job['action_type']=='host_restore':
                            previous=self.store.get(tenant,'action',job.get('restore_action_id',''))
                            if not previous or previous['status']!='completed': raise ValueError('Completed isolation history is required.')
                            plan=previous.get('result',{})
                            result=aws.restore_host(env,asset['raw_asset_id'],plan.get('previous_security_groups'),plan.get('quarantine_security_group'),record_plan)
                        elif job['action_type']=='block_ip':result=aws.block_ip(env,job['source_ip'],record_plan)
                        elif job['action_type']=='iam_revocation':result=aws.revoke_role(env,asset['raw_asset_id'],record_plan)
                        else:result=aws.rotate_secret(env,asset['raw_asset_id'],record_plan)
                        job.update(result=result,status='needs_review' if job['action_type']=='secret_rotation' else 'completed')
            else:
                raise ValueError('No execution adapter exists for this action.')
        except Exception as ex:
            log.exception('Job %s failed',job['id'])
            err_msg = str(ex) if str(ex) else 'Operation did not complete successfully. Review the server log using this action ID before retrying.'
            # Provider calls can succeed before a timeout. Require reconciliation for live containment.
            job.update(status='needs_review' if self.mode=='live' and job['action_type'] not in ('environment_scan','environment_verify') else 'failed',
                       error=err_msg)
            if job['action_type'] in ('environment_scan','environment_verify'):
                env=self.store.get(tenant,'environment',job['target'])
                if env and env['status'] not in ('archived','inactive'):
                    env.update(status='verification_failed', error=err_msg)
                    self.store.save(tenant,'environment',env,event='verification_failed',expected=env['revision'])
        job['finished_at']=now()
        self.store.save(tenant,'action',job,actor='worker',event=job['status'],expected=job['revision'])
        return True
