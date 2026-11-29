// Copied into the pinned MCP checkout's test directory by the existing runner.
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { createApp } from '../dist/app.js';
import { loadConfig, requiredAuthorizationScopes } from '../dist/config.js';
import { validateClaims } from '../dist/auth.js';

const [name, flag, count, audience, provider = "chatgpt"] = process.argv.slice(2);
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
    assert(plan.structuredContent.items.every(item => item.worker_id === 'worker-'+name && item.day === '2026-12-07'));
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
} finally {
  await client.close();
  await app.close();
}
