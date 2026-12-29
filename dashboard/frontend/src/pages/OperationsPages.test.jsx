import React from 'react';
import { beforeEach, afterEach, it, expect, vi } from 'vitest';
import { render, screen, cleanup, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { Session } from '../components/Common';
import { Sources, Rules, Correlations, EvidencePanel, Audit } from './OperationsPages';
import { get, post, patch } from '../api/client';
vi.mock('../api/client',()=>({get:vi.fn(),post:vi.fn(),patch:vi.fn(),errorText:e=>e.message}));
const rule={id:'RULE-AWS-001',name:'Failed AWS logins',severity:'HIGH',mitre_tactic:'Credential Access',mitre_technique:'T1110.001',condition:{dataset:'cloudtrail',action:'ConsoleLogin',outcome:'failure'},threshold:{field:'source.ip',count:5,time_window_seconds:60},suppression_seconds:60,enabled:true,version:1,revision:1};
const source={id:'src-1',name:'Linux collector',environment:'env-1',dataset:'syslog',status:'active',telemetry_status:'fresh',events_per_second:0.1,accepted:6,duplicates:1,rejected:0,dropped:0,late:0,lag:5,enabled:1,revision:1};
function mount(Component,role='admin'){return render(<Session.Provider value={{user:{role,username:'tester',tenant:'one'}}}><MemoryRouter><Component/></MemoryRouter></Session.Provider>);}
beforeEach(()=>{vi.resetAllMocks();get.mockImplementation(async p=>{
  if(p==='/sources')return {items:[source],warnings:[],pending_index:0,mode:'demo'};
  if(p==='/environments')return [{id:'env-1',name:'Local lab',status:'demo'}];
  if(p==='/rules')return {items:[rule]};
  if(p==='/exceptions')return {items:[]};
  if(p==='/correlations')return {items:[{id:'g',entity:'alice',environment_id:'env-1',rule_ids:['r1','r2'],alert_ids:['ALT-1','ALT-2'],last_seen:'2026-11-16T12:00:00Z'}]};
  if(p.endsWith('/evidence'))return {items:[{id:'ev1',raw_sha256:'abc123',event:{action:'ConsoleLogin'}}],total:1,next_cursor:null};
  if(p==='/audit')return {items:[]};
  throw new Error('Unexpected endpoint '+p);
});post.mockResolvedValue({id:'src-new',token:'one-time-credential'});patch.mockResolvedValue({id:'src-1'});});
afterEach(cleanup);
it('shows source health and enrolls with chosen scope',async()=>{
  mount(Sources);expect(await screen.findByText('Linux collector')).toBeInTheDocument();
  const u=userEvent.setup();await u.type(screen.getByLabelText('Source name'),'Test host');await u.selectOptions(screen.getByLabelText('Environment'),'env-1');await u.click(screen.getByRole('button',{name:'Enroll source'}));
  expect(await screen.findByLabelText('New source credential')).toHaveValue('one-time-credential');expect(post).toHaveBeenCalledWith('/sources',expect.objectContaining({environment_id:'env-1',dataset:'syslog'}));
  await u.click(screen.getByRole('button',{name:'I saved the credential'}));expect(screen.queryByLabelText('New source credential')).not.toBeInTheDocument();
});
it('viewer sees health without administration controls',async()=>{mount(Sources,'viewer');await screen.findByText('Linux collector');expect(screen.queryByRole('button',{name:'Enroll source'})).not.toBeInTheDocument();expect(screen.queryByRole('button',{name:'Rotate credential'})).not.toBeInTheDocument();});
it('publishes an edited rule with optimistic revision',async()=>{
  post.mockResolvedValue({...rule,version:2,revision:2});mount(Rules);const u=userEvent.setup();await u.click(await screen.findByRole('button',{name:'Inspect / edit'}));await u.click(screen.getByRole('button',{name:'Validate and publish'}));
  await screen.findByText('Published version 2.');expect(post).toHaveBeenCalledWith('/rules',expect.objectContaining({revision:1,rule:expect.objectContaining({id:rule.id})}));
});
it('invalid JSON blocks rule publication and displays an error',async()=>{mount(Rules);const u=userEvent.setup();await u.clear(screen.getByLabelText('Rule JSON'));await u.type(screen.getByLabelText('Rule JSON'),'invalid');await u.click(screen.getByRole('button',{name:'Validate and publish'}));expect(await screen.findByRole('alert')).toHaveTextContent('Invalid JSON');expect(post).not.toHaveBeenCalled();});
it('runs rule tests independently of publication',async()=>{post.mockResolvedValue({accepted:5,rejected:0,detections:[{id:'ALT-test'}]});mount(Rules,'analyst');const u=userEvent.setup();await u.click(screen.getByRole('button',{name:'Run isolated test'}));expect(await screen.findByRole('status')).toHaveTextContent('5 accepted');expect(post).toHaveBeenCalledWith('/rules/test',expect.objectContaining({events:expect.any(Array)}));expect(screen.queryByRole('button',{name:'Validate and publish'})).not.toBeInTheDocument();});
it('correlations link related incidents',async()=>{mount(Correlations);expect(await screen.findByRole('link',{name:'ALT-1'})).toHaveAttribute('href','/alerts/ALT-1');expect(await screen.findByRole('link',{name:'ALT-2'})).toHaveAttribute('href','/alerts/ALT-2');});
it('provenance shows risk factors and immutable raw checksum',async()=>{mount(()=> <EvidencePanel alert={{id:'ALT-1',risk_factors:[{factor:'Rule severity',points:50,evidence:'HIGH'}],evidence:{rule_version:2,matched_event_count:1}}}/>);expect(await screen.findByText(/Original JSON SHA-256/)).toHaveTextContent('abc123');expect(screen.getByText('Rule severity')).toBeInTheDocument();});
it('audit errors are displayed instead of claiming empty history',async()=>{get.mockRejectedValue(new Error('Permission denied'));mount(Audit);expect(await screen.findByRole('alert')).toHaveTextContent('Permission denied');});
