import React from 'react';
import { render, screen, cleanup } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, afterEach, expect, it, vi } from 'vitest';
import { Session } from '../components/Common';
import Walkthrough from './Walkthrough';
import { get, post } from '../api/client';
vi.mock('../api/client',()=>({get:vi.fn(),post:vi.fn(),errorText:e=>e.message}));
beforeEach(()=>{get.mockReset();post.mockReset();get.mockImplementation(path=>Promise.resolve(path==='/health'?{mode:'demo'}:{run:null}));});
afterEach(cleanup);
function show(role='admin'){render(<MemoryRouter><Session.Provider value={{user:{role}}}><Walkthrough/></Session.Provider></MemoryRouter>);}
it('prepares the scenario and exposes persisted detections',async()=>{
 let ready=false;
 const run={created_at:'2026-11-11T10:00:00Z',events_processed:12,detections_created:6,benign_controls:2,alert_ids:['DEMO-ONE'],asset_id:'i-one'};
 get.mockImplementation(path=>Promise.resolve(path==='/health'?{mode:'demo'}:{run:ready?run:null}));
 post.mockImplementation(async()=>{ready=true;return run;});
 show();await userEvent.click(await screen.findByRole('button',{name:'Prepare demo investigation'}));
 expect(await screen.findByText('Your investigation is ready')).toBeInTheDocument();
 expect(screen.getByRole('link',{name:'Detection 1 →'})).toHaveAttribute('href','/alerts/DEMO-ONE');
 expect(post).toHaveBeenCalledWith('/demo/scenario',{});
});
it('does not let a viewer prepare the scenario',async()=>{show('viewer');expect(await screen.findByRole('button',{name:'Prepare demo investigation'})).toBeDisabled();});
it('does not request demo endpoints in live mode',async()=>{get.mockResolvedValue({mode:'live'});show();expect(await screen.findByText('Live workspace')).toBeInTheDocument();expect(get.mock.calls.every(([path])=>path==='/health')).toBe(true);});
it('shows preparation failures',async()=>{post.mockRejectedValue(new Error('Preparation unavailable'));show();await userEvent.click(await screen.findByRole('button',{name:'Prepare demo investigation'}));expect(await screen.findByRole('alert')).toHaveTextContent('Preparation unavailable');});
