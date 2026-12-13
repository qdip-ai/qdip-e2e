// Copied into the pinned MCP checkout's test directory by the existing runner.
import assert from 'node:assert/strict';
import { verify as verifySignature } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { createApp } from '../dist/app.js';
import { loadConfig, requiredAuthorizationScopes } from '../dist/config.js';
import { validateClaims } from '../dist/auth.js';

const [name, flag, count, audience, provider = "chatgpt"] = process.argv.slice(2);
const fixtureDay = process.env.E2E_FIXTURE_DAY;
const fixtureSlot09 = process.env.E2E_FIXTURE_SLOT_09;
const fixtureSlot10 = process.env.E2E_FIXTURE_SLOT_10;
const fixtureSlot11 = process.env.E2E_FIXTURE_SLOT_11;
const fixtureWarrantyEnd = process.env.E2E_FIXTURE_WARRANTY_END;
if (name === 'a' || name === 'b') {
  assert.match(fixtureDay ?? '', /^\d{4}-\d{2}-\d{2}$/);
  for (const slot of [fixtureSlot09, fixtureSlot10, fixtureSlot11]) assert(Number.isFinite(Date.parse(slot)));
  assert.match(fixtureWarrantyEnd ?? '', /^\d{4}-\d{2}-\d{2}$/);
}
if (name === 'pro-worker') {
  const mode = flag, organization_id = 'tenant-worker';
  const config = loadConfig(process.env);
  const token = process.env.E2E_WORKER_BEARER;
  const key = readFileSync(process.env.E2E_JWT_PUBLIC);
  const app = createApp(config, {
    async verifyAccessToken(value) {
      const [header, payload, signature, extra] = value.split('.');
      assert(header && payload && signature && !extra);
      const decode = part => JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
      assert.equal(decode(header).alg, 'RS256');
      assert(verifySignature('RSA-SHA256', Buffer.from(header + '.' + payload), key, Buffer.from(signature, 'base64url')));
      return {...validateClaims(decode(payload), config), token:value};
    }
  });
  const client = new Client({name:'independent-pro-worker-e2e',version:'1'},
    {versionNegotiation:{mode:{pin:'2026-07-28'}}});
  try {
    await client.connect(new StreamableHTTPClientTransport(config.resource,{
      requestInit:{headers:{authorization:'Bearer '+token}},
      fetch:(input, init)=>app.fetch(new Request(input,init))
    }));
    const call = (name, args={}) => client.callTool({name,arguments:args});
    const tool = (operation,args={}) => call('serviceops_worker_'+operation,args);
    const ok = reply => {
      assert.notEqual(reply.isError,true);
      return reply.structuredContent;
    };
    const deny = (reply, code) => {
      assert.equal(reply.isError,true);
      if (code) assert.equal(reply.structuredContent?.error?.code,code);
    };
    const names = new Set((await client.listTools()).tools.map(t=>t.name));
    for (const operation of ['list_companies','list_tasks','start_task','submit_task'])
      assert(names.has('serviceops_worker_'+operation));
    if (!['pro','trial'].includes(mode)) {
      assert(['start','business','expired-trial','expired-pro','off','pro-off','revoked'].includes(mode));
      const error = ['off','pro-off','revoked'].includes(mode) ? 'WORKER_MCP_DISABLED' : 'WORKER_PRO_REQUIRED';
      assert.deepEqual(ok(await tool('list_companies')),{companies:[]});
      deny(await tool('list_tasks',{organization_id}),error);
      const own = JSON.parse(process.env.E2E_WORKER_OWN_ASSIGNMENT);
      deny(await tool('start_task',{organization_id,...own,key:'worker-blocked-start-'+mode}),
        error);
      deny(await tool('submit_task',{organization_id,...own,key:'worker-blocked-submit-'+mode,
        checks:['inspection']}),error);
    } else {
      assert.deepEqual(ok(await tool('list_companies')),{companies:[{organization_id}]});
      const list = ok(await tool('list_tasks',{organization_id}));
      assert.equal(list.organization_id,organization_id);
      assert.equal(list.next_offset,null);
      assert.equal(list.tasks.length,1);
      const own = list.tasks[0];
      const reference = JSON.parse(process.env.E2E_WORKER_OWN_ASSIGNMENT);
      for (const name of Object.keys(reference)) assert.equal(own[name],reference[name]);
      assert.deepEqual(own.checklist,['inspection']);
      assert.equal(own.work_note,null);
      if (mode === 'trial') {
        const started = ok(await tool('start_task',{...reference,organization_id,key:'worker-trial-start'})).task;
        assert.equal(started.task_state,'in_progress');
        assert.equal(started.submitted,false);
      } else {
        const other = JSON.parse(process.env.E2E_WORKER_OTHER_ASSIGNMENT);
        deny(await tool('list_tasks',{organization_id:'tenant-b'}));
        deny(await tool('start_task',{...reference,organization_id:'tenant-b',key:'worker-foreign-start'}));
        deny(await tool('start_task',{...other,organization_id,key:'worker-other-start'}),'FORBIDDEN');
        deny(await tool('submit_task',{...other,organization_id,key:'worker-other-submit',checks:['inspection']}),'FORBIDDEN');
        assert.deepEqual(ok(await call('serviceops_list_companies')),{companies:[]});
        deny(await call('serviceops_order_details',{organization_id,order_id:own.order_id}));
        deny(await call('serviceops_order_command',{organization_id,order_id:own.order_id,
          revision:1,key:'worker-forbidden-accept',command:{action:'accept_task',task_id:own.task_id}}));
        deny(await call('serviceops_operations',{organization_id,resource:'order_history',entity_id:own.order_id}));
        assert.equal(own.task_state,'in_progress');
        assert.equal(own.submitted,false);
        const submission = {...reference,organization_id};
        deny(await tool('submit_task',{...submission,key:'worker-incomplete',checks:[]}),'INCOMPLETE_CHECKLIST');
        const work_note = process.env.E2E_WORKER_NOTE;
        const submitted = ok(await tool('submit_task',{...submission,key:'worker-submit',checks:['inspection'],work_note})).task;
        assert.equal(submitted.task_state,'submitted');
        assert.equal(submitted.submitted,true);
        assert.equal(submitted.work_note,work_note);
        assert.deepEqual(ok(await tool('list_tasks',{organization_id})).tasks,[submitted]);
      }
    }
  } finally {
    await client.close();
    await app.close();
  }
  console.log('SO_MCP_PRO_WORKER_' + mode.toUpperCase().replace('-', '_') + '=PASS');
  process.exit(0);
}
if (name === 'metadata') {
  const app = createApp(loadConfig(process.env));
  const server = createServer(async (req, res) => {
    try {
      const url = new URL(req.url, 'https://mcp.qdip.ai');
      assert(['/.well-known/oauth-protected-resource/mcp', '/healthz'].includes(url.pathname));
      assert.equal(req.method, 'GET');
      const result = await app.fetch(new Request(url, { method: 'GET', headers: req.headers }));
      res.writeHead(result.status, Object.fromEntries(result.headers));
      res.end(Buffer.from(await result.arrayBuffer()));
    } catch { res.writeHead(500); res.end(); }
  });
  server.listen(18445, '127.0.0.1');
  await new Promise(resolve => server.once('close', resolve));
  await app.close();
  process.exit(0);
}
if (name === 'route') {
  const tenant = flag, mode = count;
  assert(['a','b'].includes(tenant));
  assert(['allow','deny','quota','ro-disabled','management-disabled','management-write','module-management'].includes(mode));
  const org = 'tenant-'+tenant, foreign = 'tenant-'+(tenant === 'a' ? 'b' : 'a');
  const config = loadConfig(process.env);
  const token = 'fixture-customer-'+tenant+'-token';
  const app = createApp(config, {
    async verifyAccessToken(value) {
      assert.equal(value, token);
      return {...validateClaims({
        iss:process.env.ZITADEL_ISSUER, sub:tenant === 'a' ? '9001' : '9002',
        aud:['100','202'], client_id:'123456', exp:Math.floor(Date.now()/1000)+600,
        scope:requiredAuthorizationScopes(config).join(' ')
      }, config), token:value};
    }
  });
  const client = new Client({name:'independent-route-e2e',version:'1'},
    {versionNegotiation:{mode:{pin:'2026-07-28'}}});
  await client.connect(new StreamableHTTPClientTransport(config.resource,{
    requestInit:{headers:{authorization:'Bearer '+token}},
    fetch:(input, init)=>app.fetch(new Request(input,init))
  }));
  try {
    const tools = (await client.listTools()).tools.map(tool=>tool.name);
    assert(tools.includes('serviceops_route_orders') && tools.includes('serviceops_route_preview'));
    const orders = organization_id => client.callTool({name:'serviceops_route_orders',arguments:{organization_id}});
    const preview = (organization_id,order_id) => client.callTool({name:'serviceops_route_preview',
      arguments:{organization_id,order_ids:[order_id],driver_count:1}});
    const ownId = 'order-'+tenant;
    const management = process.env.SO_MCP_MANAGEMENT_E2E === '1';
    const details = (organization_id,order_id) => client.callTool({name:'serviceops_order_details',arguments:{organization_id,order_id}});
    const update = (organization_id,order_id,patch) => client.callTool({name:'serviceops_update_order',arguments:{organization_id,order_id,...patch}});
    if (management) assert(tools.includes('serviceops_order_details') && tools.includes('serviceops_update_order'));
    if (mode === 'module-management') {
      const compute=(command,organization_id=org)=>client.callTool({name:'serviceops_compute',arguments:{organization_id,command}});
      const read=()=>client.callTool({name:'serviceops_operations',arguments:{organization_id:org,resource:'modules'}});
      const ok=r=>{assert.notEqual(r.isError,true);return r.structuredContent.result;};
      const connect={action:'ro_connect',locality:'Gdańsk',depot_address:'Testowa 1'};
      assert.equal((await compute(connect,foreign)).isError,true);
      assert.equal((await compute({...connect,credential:'not-allowed'})).isError,true);
      assert.deepEqual(ok(await compute(connect)),{module:'ro',connected:true});
      assert.equal(ok(await compute({action:'module_test',module:'ro'})).ok,true);
      assert.equal(ok(await read()).find(x=>x.id==='ro').state,'connected');
      assert.deepEqual(ok(await compute({action:'module_disconnect',module:'ro'})),{module:'ro',connected:false});
      assert.notEqual(ok(await read()).find(x=>x.id==='ro').state,'connected');
      assert.equal((await preview(org,ownId)).isError,true);
      console.log('SO_MCP_MODULE_MANAGEMENT=PASS');
    } else if (mode === 'management-disabled') {
      const denied = await details(org,ownId);
      assert.equal(denied.isError,true);
      assert.equal(denied.structuredContent.error.code,'MCP_MANAGEMENT_DISABLED');
      assert.equal((await update(org,ownId,{revision:1,key:'denied',subject:'not allowed'})).isError,true);
      console.log('SO_MCP_MANAGEMENT_DISABLED=PASS');
    } else if (mode === 'deny') {
      assert.equal((await orders(org)).isError,true);
      assert.equal((await preview(org,ownId)).isError,true);
      if (management) assert.equal((await update(org,ownId,{revision:1,key:'denied',subject:'not allowed'})).isError,true);
    } else if (mode === 'quota') {
      assert.equal((await preview(org,ownId)).isError,true);
    } else {
      if (mode === 'management-write') {
        const before = await details(org,ownId);
        assert.notEqual(before.isError,true);
        const order = before.structuredContent.order;
        assert.equal(order.organization_id,org);
        assert.equal(order.context.latitude,undefined);
        const missing = await preview(org,ownId);
        assert.equal(missing.isError,true);
        assert.equal(missing.structuredContent.error.code,'NO_COORDINATES');
        const coordinates = tenant === 'a' ? {latitude:52.2301,longitude:21.0124} : {latitude:50.0657,longitude:19.9460};
        const patch = {revision:order.revision,key:'mcp-coordinate-restore',...coordinates};
        assert.equal((await details(foreign,ownId)).isError,true);
        assert.equal((await update(foreign,ownId,patch)).isError,true);
        assert.equal((await update(org,'order-'+(tenant==='a'?'b':'a'),patch)).isError,true);
        assert.equal((await update(org,ownId,{...patch,latitude:91})).isError,true);
        const changed = await update(org,ownId,patch);
        assert.notEqual(changed.isError,true);
        const value = changed.structuredContent.order;
        assert.equal(value.revision,order.revision+1);
        assert.deepEqual(value.context,{...order.context,...coordinates});
        assert.equal(value.subject,order.subject);
        assert.equal(value.scheduled_at,order.scheduled_at);
        assert.deepEqual((await update(org,ownId,patch)).structuredContent.order,value);
        const stale = await update(org,ownId,{...patch,key:'stale-revision'});
        assert.equal(stale.isError,true);
        assert.equal(stale.structuredContent.error.code,'REVISION_CONFLICT');
        assert.deepEqual((await details(org,ownId)).structuredContent.order,value);
        console.log('SO_MCP_MANAGEMENT_WRITE=PASS');
      }
      const list = await orders(org);
      assert.notEqual(list.isError,true);
      assert.equal(list.structuredContent.organization_id,org);
      assert.equal(list.structuredContent.truncated,false);
      const selected = list.structuredContent.orders.find(order=>order.order_id === ownId && order.has_coordinates);
      assert(selected);
      assert.equal((await orders(foreign)).isError,true);
      assert.equal((await preview(foreign,'order-'+(tenant === 'a' ? 'b' : 'a'))).isError,true);
      assert.equal((await preview(org,'order-'+(tenant === 'a' ? 'b' : 'a'))).isError,true);
      const result = await preview(org,selected.order_id);
      if (mode === 'ro-disabled') assert.equal(result.isError,true);
      else {
        assert.notEqual(result.isError,true);
        const value = result.structuredContent;
        assert.equal(value.organization_id,org);
        assert.equal(value.status,'ok');
        assert.equal(value.advisory,true);
        assert.deepEqual(value.aliases,{o0:selected.order_id});
        assert.equal(value.result.status,'FEASIBLE');
        assert.equal(value.result.caller_business_data_used,true);
        assert.equal(value.result.distance_basis,'OSRM_DRIVING_STREET_NETWORK');
        assert.match(value.result.graph_id,/^osrm-private\/poland\/mld\/[a-f0-9]{64}$/);
        assert.equal(value.result.routes.length,1);
        assert.deepEqual(value.result.routes[0].stops.map(s=>s.id),['o0']);
        assert.deepEqual(value.result.unassigned_stop_ids,[]);
      }
    }
    console.log('SO_MCP_ROUTE_'+mode.toUpperCase().replace('-','_')+'=PASS');
  } finally { await client.close(); await app.close(); }
  process.exit(0);
}
assert(["chatgpt", "claude"].includes(provider));
assert(['a','b'].includes(name));
const allowed = flag === '1';
const org = 'tenant-' + name;
const foreign = 'tenant-' + (name === 'a' ? 'b' : 'a');
const config = loadConfig(process.env);
const token = 'fixture-customer-' + name + (provider === 'claude' ? '-claude' : '') + '-token';
const liveFetch = globalThis.fetch;
globalThis.fetch = async (input, init) => {
  const response = await liveFetch(input, init);
  const target = new URL(input instanceof Request ? input.url : input);
  if (!response.ok && target.origin === process.env.MCP_SERVICEOPS_ORIGIN &&
      ["/api/v1/mcp/customer/workload", "/api/v1/mcp/customer/assignment-preview"].includes(target.pathname)) {
    const body = await response.clone().json().catch(() => null);
    const code = body?.code ?? body?.detail;
    const allowed = ["KERNEL_ERROR","KERNEL_UNREACHABLE","KERNEL_UNAUTHORIZED","KERNEL_NOT_CONFIGURED",
      "KERNEL_RESULT_INVALID","KERNEL_RESULT_NOT_ACTIONABLE","PROPOSAL_TOO_LARGE","PROPOSAL_RATE_LIMITED",
      "PROPOSAL_CONFLICT","PROPOSAL_IN_PROGRESS","PLAN_FEATURE_REQUIRED","PLAN_USAGE_LIMIT","FORBIDDEN",
      "MCP_OWNER_ONLY","MCP_DELEGATION_DENIED","MCP_CONNECTION_DISABLED","MCP_CORE_UNAVAILABLE"];
    console.log("SO_MCP_HTTP_ERROR=" + response.status + ":" + (allowed.includes(code) ? code : "UNKNOWN"));
  }
  return response;
};
const app = createApp(config, {
  async verifyAccessToken(value) {
    // Synthetic identity provider boundary only; real claims normalization.
    assert.equal(value, token);
    const claims = {
      iss: process.env.ZITADEL_ISSUER,
      sub: name === 'a' ? '9001' : '9002',
      aud: audience === 'missing' ? ['100'] : ['100','202'],
      client_id: provider === 'claude' ? '123457' : '123456', exp: Math.floor(Date.now()/1000)+600,
      scope: requiredAuthorizationScopes(config).join(' ')
    };
    return {...validateClaims(claims, config), token:value};
  }
});
const client = new Client({name:'independent-e2e',version:'1'},
  {versionNegotiation:{mode:{pin:'2026-07-28'}}});
await client.connect(new StreamableHTTPClientTransport(config.resource,{
  requestInit:{headers:{authorization:'Bearer '+token}},
  fetch:(input, init)=>app.fetch(new Request(input,init))
}));
try {
  if (audience === 'smart-di') {
    const read=(resource,extra={},organization_id=org)=>client.callTool({name:'serviceops_operations',arguments:{organization_id,resource,...extra}});
    const write=(command,organization_id=org)=>client.callTool({name:'serviceops_operation_command',arguments:{organization_id,command}});
    const compute=(command,organization_id=org)=>client.callTool({name:'serviceops_compute',arguments:{organization_id,command}});
    const ok=r=>{if(r.isError) console.log('SO_MCP_SMART_DI_ERROR='+String(r.structuredContent?.error?.code||'UNKNOWN'));assert.notEqual(r.isError,true);return r.structuredContent.result;};
    const catalog=await client.callTool({name:'serviceops_catalog',arguments:{organization_id:org,resource:'workflows'}});
    const version=catalog.structuredContent.items.find(w=>w.workflow_id==='workflow-a').id;
    const future=new Date(Date.now()+14*86400000);
    future.setUTCHours(8,0,0,0);
    const stamp=minutes=>new Date(future.getTime()+minutes*60000).toISOString();
    const create=async(subject,key,start,end)=>{
      const r=await client.callTool({name:'serviceops_create_order',arguments:{organization_id:org,key,customer_id:'client-a',workflow_version_id:version,subject}});
      assert.notEqual(r.isError,true);
      const created=r.structuredContent.order;
      const updated=await client.callTool({name:'serviceops_update_order',arguments:{organization_id:org,order_id:created.id,key:key+'-dates',revision:created.revision,scheduled_at:stamp(start),due_at:stamp(end)}});
      assert.notEqual(updated.isError,true);return updated.structuredContent.order;
    };
    const slot=async(order,key,start,end,cost,resource)=>{
      const r=await client.callTool({name:'serviceops_profit_command',arguments:{organization_id:org,key,command:{action:'add_option',order_id:order.id,starts_at:stamp(start),ends_at:stamp(end),resources:[resource],cost_minor:cost}}});
      assert.notEqual(r.isError,true);return r.structuredContent.result;
    };
    let recovery=await create('MCP recovery fixture','smart-recovery-order',0,180);
    const task_id=recovery.tasks[0].id;
    recovery=ok(await write({action:'planned_minutes',order_id:recovery.id,task_id,body:{key:'smart-recovery-duration',revision:recovery.revision,planned_minutes:60}}));
    await slot(recovery,'smart-recovery-slot',0,180,0,'smart-recovery-bay');
    const confirmed=await client.callTool({name:'serviceops_order_command',arguments:{organization_id:org,order_id:recovery.id,key:'smart-recovery-confirm',revision:recovery.revision,command:{action:'confirm'}}});
    assert.notEqual(confirmed.isError,true);
    recovery=confirmed.structuredContent.order;
    const request={action:'recovery_preview',body:{availability_confirmed:true,tasks:[{order_id:recovery.id,task_id,candidates:[{worker_id:'worker-a',starts_at:stamp(0)}]}]}};
    assert.equal((await compute(request,foreign)).isError,true);
    const proposal=ok(await compute(request));
    assert.equal(proposal.status,'pending');
    assert.equal(proposal.placements.length,1);
    assert.equal(ok(await read('recovery_proposal',{entity_id:proposal.id})).status,'pending');
    const apply={action:'recovery_apply',proposal_id:proposal.id,body:{key:'smart-recovery-apply'}};
    assert.equal((await write(apply,foreign)).isError,true);
    const applied=ok(await write(apply));
    assert.equal(applied.status,'applied');
    assert.deepEqual(ok(await write(apply)),applied);
    assert.equal((await write({...apply,body:{key:'smart-recovery-again'}})).isError,true);
    console.log('SO_MCP_SMART_RECOVERY=PASS');
    const target=await create('MCP pricing upsell fixture','smart-pricing-order',240,480);
    await slot(target,'smart-pricing-slot',240,300,1000,'smart-pricing-bay');
    const pricing={action:'price_floor',order_id:target.id,body:{tax_rate_bp:2300,target_contribution_minor:5000,candidates_net_minor:[500,6000]}};
    assert.equal((await compute(pricing,foreign)).isError,true);
    const advice=ok(await compute(pricing));
    assert.equal(advice.status,'ok');
    assert.equal(advice.floor_net_minor,1000);
    assert.equal(advice.direct_cost_minor,1000);
    assert.equal(advice.opportunity_cost_minor,0);
    assert.equal(advice.floor_gross_minor,1230);
    assert.equal(advice.target_price_net_minor,6000);
    assert(ok(await read('price_advice',{entity_id:target.id})).some(a=>a.id===advice.advice_id||a.advice_id===advice.advice_id));
    console.log('SO_MCP_SMART_PRICING=PASS');
    const extra=ok(await write({action:'upsell_service',key:'smart-upsell-service',body:{name:'MCP premium fixture',price_net_minor:20000,cost_minor:1000,duration_minutes:30}}));
    const base=await client.callTool({name:'serviceops_revenue_command',arguments:{organization_id:org,key:'smart-upsell-base',command:{action:'issue_estimate',order_id:target.id,expected_revision:0,currency:'PLN',tax_basis:'net',lines:[{description:'Base service',quantity:1,unit_price_minor:10000}]}}});
    assert.notEqual(base.isError,true);
    const offer=ok(await compute({action:'upsell_offer',order_id:target.id,body:{window_minutes:30}}));
    assert.equal(offer.status,'ok');
    assert.equal(offer.portfolio_status,'EXACT');
    assert.equal(offer.portfolio_delta_minor,19000);
    assert.deepEqual(offer.offer.map(x=>x.service_id),[extra.id]);
    const issue={action:'upsell_estimate',order_id:target.id,body:{key:'smart-upsell-issue',service_ids:[extra.id],expected_revision:1,portfolio_revision:offer.portfolio_revision}};
    assert.equal((await compute(issue,foreign)).isError,true);
    assert.equal((await compute({...issue,body:{...issue.body,key:'smart-upsell-stale',portfolio_revision:'0'.repeat(64)}})).isError,true);
    const issued=ok(await compute(issue));
    assert.equal(issued.estimate.revision,2);
    assert.equal(issued.estimate.net_minor,30000);
    assert.equal(issued.estimate.status,'issued');
    assert.equal(issued.portfolio_delta_minor,19000);
    assert.deepEqual(ok(await compute(issue)),issued);
    console.log('SO_MCP_SMART_UPSELL=PASS');
  } else if (audience === 'operations' || audience === 'operations-denied') {
    const tools=(await client.listTools()).tools.map(t=>t.name);
    assert(['serviceops_operations','serviceops_operation_command','serviceops_compute'].every(t=>tools.includes(t)));
    const read=(resource,extra={},organization_id=org)=>client.callTool({name:'serviceops_operations',arguments:{organization_id,resource,...extra}});
    const write=(command,organization_id=org)=>client.callTool({name:'serviceops_operation_command',arguments:{organization_id,command}});
    const compute=(command,organization_id=org)=>client.callTool({name:'serviceops_compute',arguments:{organization_id,command}});
    const ok=r=>{if(r.isError) console.log('SO_MCP_OPERATION_ERROR='+String(r.structuredContent?.error?.code||'UNKNOWN'));assert.notEqual(r.isError,true);return r.structuredContent.result;};
    if (audience==='operations-denied') {
      assert.equal((await read('company_profile')).isError,true);
      assert.equal((await compute({action:'assignment_create'})).isError,true);
    } else {
      const profile=ok(await read('company_profile'));
      const profileCommand={action:'save_profile',key:'fixture-ops-profile',etag:profile.etag,body:{name:'MCP operations fixture',address:'Krakow'}};
      assert.equal((await write(profileCommand,foreign)).isError,true);
      const saved=ok(await write(profileCommand));
      assert.equal(saved.name,'MCP operations fixture');
      assert.deepEqual(ok(await write(profileCommand)),saved);
      assert.equal((await write({...profileCommand,key:'fixture-ops-stale'})).isError,true);
      assert.equal(ok(await read('company_profile')).name,saved.name);
      const workflows=(await client.callTool({name:'serviceops_catalog',arguments:{organization_id:org,resource:'workflows'}})).structuredContent.items;
      const workflow=workflows.find(w=>w.workflow_id==='workflow-a');
      assert(workflow);
      const template=ok(await write({action:'repeat_template',body:{key:'fixture-repeat-template',customer_id:'client-a',workflow_version_id:workflow.id,subject:'MCP recurring fixture'}}));
      const templateId=template.id;
      assert(templateId);
      const schedule=ok(await write({action:'repeat_schedule',template_id:templateId,body:{key:'fixture-repeat-schedule',expected_revision:0,mode:'calendar',unit:'days',interval:30,start_date:fixtureDay,local_time:'09:00',timezone:'Europe/Warsaw'}}));
      assert.equal(schedule.revision,1);
      assert.equal(ok(await read('repeat_schedule',{entity_id:templateId})).revision,1);
      assert.equal((await read('repeat_schedule',{entity_id:templateId},foreign)).isError,true);
      const draft=(await client.callTool({name:'serviceops_create_order',arguments:{organization_id:org,key:'fixture-ops-order',customer_id:'client-a',workflow_version_id:workflow.id,subject:'MCP planned time fixture'}})).structuredContent.order;
      const updated=ok(await write({action:'planned_minutes',order_id:draft.id,task_id:draft.tasks[0].id,body:{key:'fixture-planned',revision:draft.revision,planned_minutes:45}}));
      assert.equal(updated.revision,draft.revision+1);
      const upsellCommand={action:'upsell_service',key:'fixture-upsell',body:{name:'MCP upsell fixture',price_net_minor:10000,cost_minor:4000,duration_minutes:30}};
      const upsell=ok(await write(upsellCommand));
      assert(upsell.id);
      assert.deepEqual(ok(await write(upsellCommand)),upsell);
      assert(ok(await read('upsell_services')).some(row=>row.id===upsell.id));
      for(const resource of ['plan','modules','operations_radar','operations_stats','bottlenecks','weekly_report','repeat_templates','repeat_calendar','repeat_reminders','repeat_opportunities','repeat_decisions','repeat_outcomes','mix_evidence','mix_decisions','upsell_outcomes','intake_settings','intake_requests','rr_requirements']) ok(await read(resource));
      for(const resource of ['order_history','order_evidence','work_time','labor_cost','mix_cost','upsell_candidates']) ok(await read(resource,{entity_id:draft.id}));
      assert.equal((await compute({action:'assignment_create'},foreign)).isError,true);
      const proposal=ok(await compute({action:'assignment_create'}));
      assert(['pending','nothing_to_assign','ok'].includes(proposal.status)||proposal.proposal_id||proposal.id);
      console.log('SO_MCP_OPERATIONS_PROTOCOL=PASS');
    }
  } else if (audience === 'inventory-assets') {
    const tools=(await client.listTools()).tools.map(t=>t.name);
    assert(['serviceops_inventory','serviceops_inventory_command','serviceops_assets','serviceops_asset_command'].every(t=>tools.includes(t)));
    const read=(name,resource,extra={},organization_id=org)=>client.callTool({name,arguments:{organization_id,resource,...extra}});
    const write=(name,key,command,organization_id=org)=>client.callTool({name,arguments:{organization_id,key,command}});
    const inv='serviceops_inventory', assetTool='serviceops_assets', iw='serviceops_inventory_command', aw='serviceops_asset_command';
    const ok=result=>{
      if(result.isError) {
        const code=result.structuredContent?.error?.code;
        const allowed=['FORBIDDEN','INVALID_REQUEST','INCOMPATIBLE_VERSION','INDETERMINATE','INTERNAL_ERROR',
          'MCP_RATE_LIMITED','PLAN_USAGE_LIMIT','PLAN_FEATURE_REQUIRED','MCP_MANAGEMENT_DISABLED','REVISION_CONFLICT',
          'INVALID_MATERIAL','INVALID_HISTORY','INSUFFICIENT_STOCK','MATERIALS_ALLOCATED','NOT_FOUND','INVALID_TRANSITION'];
        console.log('SO_MCP_INVENTORY_ERROR='+(allowed.includes(code)?code:'UNKNOWN'));
        const line=new Error().stack?.match(/e2e-serviceops-customer\.mjs:(\d+):\d+\)\s*$/m);
        if(line) console.log('SO_MCP_INVENTORY_JS_LINE='+line[1]);
      }
      assert.notEqual(result.isError,true);return result.structuredContent;
    };
    const item={action:'put_stock',sku:'MCP-PRIMARY',name:'Primary',unit:'pcs',on_hand:10,lead_time_days:2,expected_revision:0};
    assert.equal((await write(iw,'foreign-stock',item,foreign)).isError,true);
    const primary=ok(await write(iw,'primary-stock',item)).result;
    assert.deepEqual(ok(await write(iw,'primary-stock',item)).result,primary);
    const alt=ok(await write(iw,'alt-stock',{...item,sku:'MCP-ALT',name:'Alternate'})).result;
    const substitute={action:'put_substitute',sku:primary.sku,alternate_sku:alt.sku,primary_units:1,alternate_units:1,
      priority:1,cost_cents_per_lot:0,compatibility:'Explicit fixture compatibility',expected_revision:primary.revision};
    const rule=ok(await write(iw,'approve-substitute',substitute)).result;
    assert.deepEqual(ok(await write(iw,'approve-substitute',substitute)).result,rule);
    assert.equal(ok(await read(inv,'substitutes',{sku:primary.sku})).result[0].alternate_sku,alt.sku);
    // An unknown intervening day correctly truncates observed history; import yesterday.
    const day=new Date(Date.now()-86400000).toISOString().slice(0,10);
    const imported=ok(await write(iw,'usage-history',{action:'import_history',sku:primary.sku,expected_revision:rule.revision,history:[{day,units:2}]})).result;
    assert.equal(imported.inserted,1);
    assert(ok(await read(inv,'history',{sku:primary.sku})).result.history.some(x=>x.day===day&&x.units===2));
    const workflows=ok(await client.callTool({name:'serviceops_catalog',arguments:{organization_id:org,resource:'workflows'}})).items;
    const workflow=workflows.find(w=>w.workflow_id==='workflow-a');
    let order=ok(await client.callTool({name:'serviceops_create_order',arguments:{organization_id:org,key:'inventory-order',customer_id:'client-a',workflow_version_id:workflow.id,subject:'MCP inventory asset fixture'}})).order;
    const task_id=order.tasks[0].id;
    const materials=(action,extra={})=>({action,order_id:order.id,task_id,revision:order.revision,...extra});
    order=ok(await write(iw,'require-material',materials('set_requirements',{requirements:{[primary.sku]:3}}))).result;
    order=ok(await write(iw,'substitute-material',materials('apply_substitutions',{selections:{[primary.sku]:alt.sku},expected_stock_revisions:{[primary.sku]:imported.revision}}))).result;
    order=ok(await write(iw,'reserve-material',materials('reserve'))).result;
    assert.equal(ok(await read(inv,'materials',{order_id:order.id})).result[0].reserved,3);
    const stock=ok(await read(inv,'stock')).result.find(row=>row.sku===alt.sku);
    assert.equal(stock.available,7);
    assert.equal((await write(iw,'understock',{...item,sku:alt.sku,name:alt.name,expected_revision:stock.revision,on_hand:2})).structuredContent.error.code,'INSUFFICIENT_STOCK');
    order=ok(await write(iw,'release-material',materials('release'))).result;
    assert.equal(ok(await read(inv,'materials',{order_id:order.id})).result[0].reserved,0);
    const assetInput={action:'create_asset',customer_id:'client-a',name:'MCP asset fixture',kind:'vehicle',identifiers:{vin:'MCPTEST'},metadata:{}};
    const asset=ok(await write(aw,'asset-create',assetInput)).result;
    assert.deepEqual(ok(await write(aw,'asset-create',assetInput)).result,asset);
    assert.equal((await read(assetTool,'detail',{asset_id:asset.id},foreign)).isError,true);
    const updated=ok(await write(aw,'asset-update',{action:'update_asset',asset_id:asset.id,expected_revision:1,name:'MCP asset renamed',kind:asset.kind,identifiers:asset.identifiers,metadata:{}})).result;
    assert.equal(updated.revision,2);
    assert.deepEqual(ok(await read(assetTool,'detail',{asset_id:asset.id})).result,updated);
    order=ok(await write(aw,'asset-associate',{action:'set_order_asset',order_id:order.id,revision:order.revision,asset_id:asset.id})).result;
    assert.equal(order.asset_id,asset.id);
    assert.equal(ok(await read(assetTool,'history',{asset_id:asset.id})).result.items.length,0);
    assert.equal((await write(aw,'premature-warranty',{action:'record_warranty',asset_id:asset.id,order_id:order.id,expected_revision:0,terms:'Fixture',starts_on:fixtureDay,ends_on:fixtureWarrantyEnd})).isError,true);
    console.log('SO_MCP_INVENTORY_ASSETS_PROTOCOL=PASS');
  } else if (audience === 'profit' || audience === 'profit-plan-denied') {
    const tools=(await client.listTools()).tools.map(t=>t.name);
    assert(['serviceops_profit_options','serviceops_profit_preview','serviceops_profit_command'].every(t=>tools.includes(t)));
    const options=(organization_id=org)=>client.callTool({name:'serviceops_profit_options',arguments:{organization_id}});
    const preview=(organization_id=org)=>client.callTool({name:'serviceops_profit_preview',arguments:{organization_id}});
    const write=(key,command,organization_id=org)=>client.callTool({name:'serviceops_profit_command',arguments:{organization_id,key,command}});
    const ok=result=>{assert.notEqual(result.isError,true);return result.structuredContent;};
    const slot={action:'add_option',order_id:'order-a-0',starts_at:fixtureSlot09,ends_at:fixtureSlot10,resources:['worker-a'],cost_minor:0};
    if(audience==='profit-plan-denied') {
      assert.equal((await options()).structuredContent.error.code,'PLAN_FEATURE_REQUIRED');
      assert.equal((await preview()).structuredContent.error.code,'PLAN_FEATURE_REQUIRED');
      assert.equal((await write('profit-denied',slot)).structuredContent.error.code,'PLAN_FEATURE_REQUIRED');
    } else {
      assert.deepEqual(ok(await options()).items,[]);
      assert.equal(ok(await preview()).result.status,'nothing_to_optimize');
      assert.equal((await write('foreign-slot',slot,foreign)).isError,true);
      const fixed=ok(await write('fixed-slot',slot)).result;
      assert.deepEqual(ok(await write('fixed-slot',slot)).result,fixed);
      const workflows=ok(await client.callTool({name:'serviceops_catalog',arguments:{organization_id:org,resource:'workflows'}})).items;
      const workflow=workflows.find(w=>w.workflow_id==='workflow-a');
      assert(workflow);
      const draft=ok(await client.callTool({name:'serviceops_create_order',arguments:{organization_id:org,key:'profit-order',customer_id:'client-a',workflow_version_id:workflow.id,subject:'MCP profit fixture'}})).order;
      assert.equal(draft.state,'draft');
      ok(await client.callTool({name:'serviceops_revenue_command',arguments:{organization_id:org,key:'profit-estimate',command:{
        action:'issue_estimate',order_id:draft.id,expected_revision:0,currency:'PLN',tax_basis:'net',lines:[{description:'Work',quantity:1,unit_price_minor:20000}]}}}));
      const alternative={...slot,order_id:draft.id,starts_at:fixtureSlot10,ends_at:fixtureSlot11,cost_minor:1000};
      const candidate=ok(await write('candidate-slot',alternative)).result;
      const proposal=ok(await preview()).result;
      assert.equal(proposal.status,'ok');
      assert.equal(proposal.margin_minor,19000);
      assert.equal(proposal.selected.length,2);
      assert.equal((await preview(foreign)).isError,true);
      const changed=ok(await write('delete-candidate',{action:'delete_option',option_id:candidate.id})).result;
      assert.equal(changed.status,'deleted');
      assert.deepEqual(ok(await write('delete-candidate',{action:'delete_option',option_id:candidate.id})).result,changed);
      assert.equal((await write('stale-decision',{action:'apply_decision',decision_id:proposal.decision_id})).structuredContent.error.code,'PROPOSAL_CONFLICT');
      ok(await write('candidate-new',alternative));
      const fresh=ok(await preview()).result;
      assert.equal(fresh.status,'ok');
      const apply={action:'apply_decision',decision_id:fresh.decision_id};
      const applied=ok(await write('apply-profit',apply)).result;
      assert.deepEqual(applied.accepted_orders,[draft.id]);
      assert.deepEqual(ok(await write('apply-profit',apply)).result,applied);
      assert.equal((await write('apply-again',apply)).structuredContent.error.code,'PROPOSAL_ALREADY_APPLIED');
      console.log('SO_MCP_PROFIT_PROTOCOL=PASS');
    }
  } else if (audience === 'revenue' || audience === 'revenue-plan-denied') {
    const tools=(await client.listTools()).tools.map(t=>t.name);
    assert(['serviceops_revenue','serviceops_revenue_command'].every(t=>tools.includes(t)));
    const order_id='order-a-0';
    const read=(resource,extra={},organization_id=org)=>client.callTool({name:'serviceops_revenue',arguments:{organization_id,resource,...extra}});
    const write=(key,command,organization_id=org)=>client.callTool({name:'serviceops_revenue_command',arguments:{organization_id,key,command}});
    const ok=result=>{assert.notEqual(result.isError,true);return result.structuredContent;};
    const issue={action:'issue_estimate',order_id,expected_revision:0,currency:'PLN',tax_basis:'net',
      lines:[{description:'Fixture service',quantity:'1.5',unit_price_minor:10001,tax_rate_bp:2300}]};
    if(audience==='revenue-plan-denied') {
      assert.equal((await read('estimates',{order_id})).structuredContent.error.code,'PLAN_FEATURE_REQUIRED');
      assert.equal((await write('fixture-denied-estimate',issue)).structuredContent.error.code,'PLAN_FEATURE_REQUIRED');
    } else {
      assert.deepEqual(ok(await read('estimates',{order_id})).items,[]);
      assert.equal((await write('foreign-estimate',issue,foreign)).isError,true);
      assert.equal((await read('estimates',{order_id:'order-b-0'})).isError,true);
      const first=ok(await write('fixture-estimate-1',issue)).estimate;
      assert.equal(first.total_minor,18452);
      assert.deepEqual(ok(await write('fixture-estimate-1',issue)).estimate,first);
      assert.equal((await write('fixture-stale-estimate',issue)).structuredContent.error.code,'REVISION_CONFLICT');
      const second=ok(await write('fixture-estimate-2',{...issue,expected_revision:1})).estimate;
      assert.equal(second.revision,2);
      assert.deepEqual(ok(await read('estimates',{order_id})).items.map(e=>e.status),['superseded','issued']);
      const withdraw={action:'withdraw_estimate',order_id,estimate_id:second.id};
      const final=ok(await write('fixture-estimate-withdraw',withdraw)).estimate;
      assert.equal(final.status,'withdrawn');
      assert.deepEqual(ok(await write('fixture-estimate-withdraw',withdraw)).estimate,final);
      assert.equal(ok(await read('summary')).summary.open_estimates,0);
      assert(ok(await read('audit',{order_id})).items.some(e=>e.type==='estimate_withdrawn'));
      assert.deepEqual(ok(await read('additional_work',{order_id})).items,[]);
      assert.equal((await write('invalid-customer-approval',{action:'approve_estimate',order_id,estimate_id:second.id})).isError,true);
      console.log('SO_MCP_REVENUE_PROTOCOL=PASS');
    }
  } else if (audience === 'lifecycle' || audience === 'lifecycle-deny') {
    const tools = (await client.listTools()).tools.map(t=>t.name);
    assert(['serviceops_catalog','serviceops_create_order','serviceops_order_command','serviceops_catalog_details','serviceops_catalog_command','serviceops_workflow_details','serviceops_workflow_command'].every(t=>tools.includes(t)));
    const workflowRead=(organization_id,kind,entity_id)=>client.callTool({name:'serviceops_workflow_details',arguments:{organization_id,kind,entity_id}});
    const workflowWrite=(key,command,organization_id=org)=>client.callTool({name:'serviceops_workflow_command',arguments:{organization_id,key,command}});
    const catalogDetails = (organization_id,resource,entity_id) => client.callTool({name:'serviceops_catalog_details',arguments:{organization_id,resource,entity_id}});
    const catalogWrite = (key,command,organization_id=org) => client.callTool({name:'serviceops_catalog_command',arguments:{organization_id,key,command}});
    const catalog = (organization_id,resource) => client.callTool({name:'serviceops_catalog',arguments:{organization_id,resource}});
    const create = args => client.callTool({name:'serviceops_create_order',arguments:args});
    const command = (order,action,extra={},organization_id=org) => client.callTool({name:'serviceops_order_command',arguments:{
      organization_id,order_id:order.id,revision:order.revision,key:'fixture-'+order.id+'-'+action+'-'+order.revision,command:{action,...extra}}});
    const ok = result => { assert.notEqual(result.isError,true); return result.structuredContent; };
    if (audience === 'lifecycle-deny') {
      assert.equal((await catalog(org,'customers')).structuredContent.error.code,'MCP_MANAGEMENT_DISABLED');
      assert.equal((await catalogWrite('denied',{action:'create_customer',name:'Denied'})).structuredContent.error.code,'MCP_MANAGEMENT_DISABLED');
      assert.equal((await workflowWrite('denied-workflow',{action:'create_draft',workflow_id:'denied'})).structuredContent.error.code,'MCP_MANAGEMENT_DISABLED');
      assert.equal((await create({organization_id:org,key:'denied',subject:'denied',customer_id:'client-a',workflow_version_id:'denied'})).isError,true);
    } else {
      const newCustomer={action:'create_customer',name:'MCP catalog fixture',email:'fixture@example.test'};
      assert.equal((await catalogWrite('foreign-client',newCustomer,foreign)).isError,true);
      const customer=ok(await catalogWrite('fixture-catalog-client',newCustomer));
      assert.deepEqual(ok(await catalogWrite('fixture-catalog-client',newCustomer)),customer);
      assert.deepEqual(ok(await catalogDetails(org,'customers',customer.entry.id)),customer);
      assert.equal((await catalogDetails(foreign,'customers',customer.entry.id)).isError,true);
      const update={action:'update_customer',entity_id:customer.entry.id,etag:customer.etag,name:'MCP catalog renamed',phone:'+48123456789',email:'fixture@example.test',address:''};
      const changed=ok(await catalogWrite('fixture-catalog-update',update));
      assert.equal(changed.entry.name,'MCP catalog renamed');
      assert.equal((await catalogWrite('fixture-catalog-stale',update)).structuredContent.error.code,'REVISION_CONFLICT');
      const worker=ok(await catalogWrite('fixture-catalog-worker',{action:'create_worker',display_name:'MCP worker fixture',skills:[],availability:{days:[1]}}));
      assert.equal(worker.entry.role,'worker');
      assert.deepEqual(ok(await catalogDetails(org,'workers',worker.entry.id)),worker);
      const changedWorker=ok(await catalogWrite('fixture-catalog-worker-update',{action:'update_worker',entity_id:worker.entry.id,etag:worker.etag,
        display_name:'MCP worker renamed',skills:['field'],availability:{days:[2]}}));
      assert.deepEqual(changedWorker.entry.skills,['field']);
      assert.equal((await catalogWrite('fixture-invalid-role',{action:'update_worker',entity_id:worker.entry.id,etag:changedWorker.etag,
        display_name:'Bad',skills:[],availability:{days:[]},role:'owner'})).isError,true);
      const column=ok(await catalogWrite('fixture-catalog-column',{action:'create_column',name:'MCP column fixture',position:1}));
      const updatedColumn=ok(await catalogWrite('fixture-catalog-column-update',{action:'update_column',entity_id:column.entry.id,etag:column.etag,name:'MCP column renamed',position:2}));
      const customers=ok(await catalog(org,'customers'));
      const workflows=ok(await catalog(org,'workflows'));
      const workers=ok(await catalog(org,'workers'));
      assert(customers.items.some(x=>x.id==='client-a'));
      assert(workers.items.some(x=>x.id==='worker-a'));
      assert.equal((await catalog(foreign,'customers')).isError,true);
      const input={organization_id:org,key:'fixture-lifecycle-create',subject:'MCP lifecycle fixture',
        customer_id:'client-a',workflow_version_id:workflows.items[0].id};
      assert.equal((await create({...input,organization_id:foreign})).isError,true);
      let order=ok(await create(input)).order;
      assert.equal(order.state,'draft');
      assert.deepEqual(ok(await create(input)).order,order);
      order=ok(await command(order,'confirm')).order;
      assert.equal(order.state,'open');
      order=ok(await command(order,'move',{column_id:column.entry.id})).order;
      assert.equal((await catalogWrite('fixture-column-not-empty',{action:'archive_column',entity_id:column.entry.id,etag:updatedColumn.etag})).structuredContent.error.code,'COLUMN_NOT_EMPTY');
      order=ok(await command(order,'move',{column_id:null})).order;
      const archived=ok(await catalogWrite('fixture-column-archive',{action:'archive_column',entity_id:column.entry.id,etag:updatedColumn.etag}));
      assert.equal(archived.entry.archived,true);
      assert.equal((await catalogDetails(org,'columns',column.entry.id)).isError,true);
      console.log('SO_MCP_CATALOG_PROTOCOL=PASS');
      const task=order.tasks[0].id;
      assert.equal((await command(order,'assign',{task_id:task,worker_id:'worker-b'})).isError,true);
      order=ok(await command(order,'assign',{task_id:task,worker_id:'worker-a'})).order;
      assert.equal(order.assignments[0].worker_membership_id,'worker-a');
      assert.equal((await command({...order,revision:order.revision-1},'cancel',{reason:'stale'})).structuredContent.error.code,'REVISION_CONFLICT');
      order=ok(await command(order,'cancel',{reason:'fixture complete'})).order;
      assert.equal(order.state,'cancelled');
      assert.equal(order.assignments[0].status,'ended');
      console.log('SO_MCP_LIFECYCLE_PROTOCOL=PASS');
      const workflow_id='mcp-workflow-fixture';
      const createDraft={action:'create_draft',workflow_id};
      const draft=ok(await workflowWrite('workflow-create',createDraft));
      assert.deepEqual(ok(await workflowWrite('workflow-create',createDraft)),draft);
      assert.deepEqual(ok(await workflowRead(org,'draft',workflow_id)),draft);
      assert.equal((await workflowRead(foreign,'draft',workflow_id)).isError,true);
      assert.equal((await workflowWrite('foreign-draft',createDraft,foreign)).isError,true);
      assert.equal((await workflowWrite('empty-publish',{action:'publish_draft',workflow_id,revision:1})).structuredContent.error.code,'INVALID_WORKFLOW');
      const definition={name:'MCP workflow fixture',stages:[{id:'stage'}],tasks:[{id:'task',stage_id:'stage',checklist:['inspection']}]};
      const edit={action:'edit_draft',workflow_id,revision:1,definition};
      const edited=ok(await workflowWrite('workflow-edit',edit));
      assert.equal(edited.revision,2);
      assert.equal((await workflowWrite('stale-edit',edit)).structuredContent.error.code,'REVISION_CONFLICT');
      const drafts=ok(await catalog(org,'workflow_drafts'));
      assert(drafts.items.some(x=>x.id===workflow_id&&x.revision===2));
      const publish={action:'publish_draft',workflow_id,revision:2};
      const first=ok(await workflowWrite('workflow-publish',publish));
      assert.equal(first.version,1);
      assert.deepEqual(first.definition,definition);
      assert.deepEqual(ok(await workflowWrite('workflow-publish',publish)),first);
      assert.deepEqual(ok(await workflowRead(org,'version',first.id)),first);
      assert.equal((await workflowRead(org,'draft',workflow_id)).isError,true);
      const cloned=ok(await workflowWrite('workflow-clone',{...createDraft,from_version_id:first.id}));
      assert.deepEqual(cloned.definition,definition);
      const secondDef={...definition,name:'MCP workflow fixture v2'};
      ok(await workflowWrite('workflow-edit-v2',{...edit,definition:secondDef}));
      const second=ok(await workflowWrite('workflow-publish-v2',publish));
      assert.equal(second.version,2);
      assert.deepEqual(second.definition,secondDef);
      assert.deepEqual(ok(await workflowRead(org,'version',first.id)),first);
      console.log('SO_MCP_WORKFLOW_PROTOCOL=PASS');
      if (process.env.SO_MCP_TASK_EXECUTION_E2E === '1') {
        let execution=ok(await create({organization_id:org,key:'fixture-execution-order',subject:'MCP awaiting acceptance',
          customer_id:'client-a',workflow_version_id:first.id})).order;
        execution=ok(await command(execution,'confirm')).order;
        const task_id=execution.tasks[0].id;
        execution=ok(await command(execution,'assign',{task_id,worker_id:'worker-a'})).order;
        const assignment_id=execution.assignments[0].id;
        const taskCommand=()=>({task_id,assignment_id,task_revision:execution.tasks[0].revision});
        assert.equal((await command(execution,'start_task',taskCommand(),foreign)).isError,true);
        assert.equal((await command(execution,'start_task',{...taskCommand(),task_revision:999})).structuredContent.error.code,'REVISION_CONFLICT');
        execution=ok(await command(execution,'start_task',taskCommand())).order;
        assert.equal(execution.tasks[0].state,'in_progress');
        assert.equal((await command(execution,'submit_task',{...taskCommand(),checks:[]})).structuredContent.error.code,'INCOMPLETE_CHECKLIST');
        const submitted=await command(execution,'submit_task',{...taskCommand(),checks:['inspection']});
        const replay=await command(execution,'submit_task',{...taskCommand(),checks:['inspection']});
        execution=ok(submitted).order;
        assert.deepEqual(ok(replay).order,execution);
        assert.equal(execution.tasks[0].state,'submitted');
        execution=ok(await command(execution,'accept_task',{task_id})).order;
        execution=ok(await command(execution,'handover')).order;
        assert.equal(execution.state,'awaiting_acceptance');
        const reread=await client.callTool({name:'serviceops_order_details',arguments:{organization_id:org,order_id:execution.id}});
        assert.equal(ok(reread).order.state,'awaiting_acceptance');
        console.log('SO_MCP_TASK_AWAITING_ACCEPTANCE=PASS');
      }
    }
  } else {
  console.log("SO_MCP_ASSERT=GENERIC_DENIAL");
  const generic = await client.callTool({name:'qdip_list_capabilities',arguments:{}});
  assert.equal(generic.isError,true);
  assert.equal(generic.structuredContent.error.code,'UNAUTHORIZED');
  console.log("SO_MCP_ASSERT=COMPANY_LIST");
  const list = await client.callTool({name:'serviceops_list_companies',arguments:{}});
  const summary = organization_id => client.callTool({name:'serviceops_order_summary',arguments:{organization_id}});
  if (audience === 'missing') {
    assert.equal(list.isError,true);
    assert.equal(list.structuredContent.error.code,'OAUTH_SCOPE_REQUIRED');
  } else if (audience === 'grant-denied') {
    assert.equal(list.isError,true);
  } else {
    assert.notEqual(list.isError,true);
    assert.deepEqual(list.structuredContent,{companies: allowed ? [{organization_id:org}] : []});
  }
  console.log('SO_MCP_ASSERT=SUMMARY');
  const own = await summary(org);
  if (allowed) {
    assert.notEqual(own.isError,true);
    assert.equal(own.structuredContent.organization_id,org);
    assert.equal(own.structuredContent.total_orders,Number(count));
    assert.equal(Object.values(own.structuredContent.orders).reduce((a,b)=>a+b,0),Number(count));
  } else assert.equal(own.isError,true);
  console.log('SO_MCP_ASSERT=FOREIGN_SUMMARY');
  assert.equal((await summary(foreign)).isError,true);
  const workload = organization_id => client.callTool({name:'serviceops_worker_workload',arguments:{organization_id}});
  const preview = organization_id => client.callTool({name:'serviceops_assignment_preview',arguments:{organization_id}});
  const load = await workload(org);
  if (allowed) {
    const code = load.structuredContent?.error?.code;
    console.log("SO_MCP_OPERATION=" + (load.isError ? "WORKLOAD_DENIED" : "WORKLOAD_RETURNED"));
    if (load.isError && ["FORBIDDEN","UNAUTHORIZED","INCOMPATIBLE_VERSION","INVALID_REQUEST","OAUTH_SCOPE_REQUIRED","SDK_UNAVAILABLE","INTERNAL_ERROR"].includes(code))
      console.log("SO_MCP_TOOL_ERROR=" + code);
  }
  const plan = await preview(org);
  if (allowed) {
    const code = plan.structuredContent?.error?.code;
    console.log("SO_MCP_OPERATION=" + (plan.isError ? "PREVIEW_DENIED" : "PREVIEW_RETURNED"));
    if (plan.isError && ["FORBIDDEN","UNAUTHORIZED","INCOMPATIBLE_VERSION","INVALID_REQUEST","OAUTH_SCOPE_REQUIRED","SDK_UNAVAILABLE","INTERNAL_ERROR"].includes(code))
      console.log("SO_MCP_TOOL_ERROR=" + code);
    console.log('SO_MCP_ASSERT=WORKLOAD_RESULT');
    assert.notEqual(load.isError,true);
    assert.deepEqual(load.structuredContent,{organization_id:org,metric:'active_task_count',
      workers:[{worker_id:'worker-'+name,active_tasks:0}]});
    console.log('SO_MCP_ASSERT=PREVIEW_RESULT');
    assert.notEqual(plan.isError,true);
    assert.equal(plan.structuredContent.organization_id,org);
    assert.equal(plan.structuredContent.status,'preview');
    assert.equal(plan.structuredContent.metric,'active_task_count');
    console.log('SO_MCP_ASSERT=PREVIEW_ORDER_IDS');
    assert.deepEqual(plan.structuredContent.items.map(item => item.order_id).sort(),
      Array.from({length:Number(count)},(_,i)=>'order-'+name+'-'+i));
    console.log('SO_MCP_ASSERT=PREVIEW_WORKER_DAY');
    assert(plan.structuredContent.items.every(item => item.worker_id === 'worker-'+name && item.day === fixtureDay));
    console.log('SO_MCP_ASSERT=PREVIEW_COMPLETE');
    assert.deepEqual(plan.structuredContent.unassigned,[]);
    assert.deepEqual(plan.structuredContent.excluded,[]);
  } else {
    assert.equal(load.isError,true);
    assert.equal(plan.isError,true);
  }
  console.log('SO_MCP_ASSERT=FOREIGN_WORKLOAD');
  assert.equal((await workload(foreign)).isError,true);
  console.log('SO_MCP_ASSERT=FOREIGN_PREVIEW');
  assert.equal((await preview(foreign)).isError,true);
  console.log('SO_MCP_ASSERT=COMPLETE');
  }
} finally {
  await client.close();
  await app.close();
}
