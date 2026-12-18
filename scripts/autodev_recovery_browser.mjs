/** Browser E2E for AutoDev recovery in qdip-e2e.
 * Auth is out of scope. Recovery modes reuse an already-authenticated
 * Playwright storageState. No backend route mocks, no provider retries.
 */
import {chromium} from '@playwright/test';
import {mkdirSync} from 'node:fs';
import {resolve} from 'node:path';

const SITE='https://autodev.qdip.ai';
const MODE=process.env.QDIP_E2E_AUTODEV_MODE||'smoke';
const SESSION=process.env.QDIP_E2E_AUTODEV_STORAGE_STATE;
const RUN=process.env.QDIP_E2E_AUTODEV_RUN_ID||'';
const APPROVED=process.env.QDIP_E2E_AUTODEV_NO_CHARGE_RUN||'';
const DIR=resolve(process.env.QDIP_E2E_BROWSER_EVIDENCE_DIR||'/tmp/qdip-e2e-autodev');
const VIEWS=[['desktop',1440,900],['mobile-portrait',390,844],['mobile-landscape',844,390]];
const check=(ok,code)=>{if(!ok)throw Error(code)};
const tag=s=>s.toUpperCase().replaceAll('-','_');
const safeError=e=>e instanceof Error&&/^[A-Z0-9_]{5,90}$/.test(e.message)
 ?e.message:'BROWSER_FAILURE_REDACTED';

async function screenshot(page,stage){await page.screenshot({
 path:resolve(DIR,'autodev-'+stage+'.png'),fullPage:true});}
async function realReview(page){
 const result=await page.evaluate(async()=>{
  // Read existing OIDC browser state only, without login or credential changes.
  let token=null;
  for(let i=0;i<localStorage.length;i++){
   const key=localStorage.key(i);
   if(!key?.startsWith('oidc.user:'))continue;
   try{const user=JSON.parse(localStorage.getItem(key)||'{}');
    if(typeof user.access_token==='string'){token=user.access_token;break;}
   }catch{}
  }
  if(!token)return {status:0};
  try{
   const response=await fetch('/v1/autodev/ai-attempts/review',{
    method:'GET',headers:{Authorization:'Bearer '+token,Accept:'application/json'},
    cache:'no-store',redirect:'error'});
   return {status:response.status,data:response.ok?await response.json():null};
  }catch{return {status:0};}
 });
 check(result.status===200,'CONTROLLER_REVIEW_NOT_AVAILABLE');
 check(result.data?.schemaVersion===1&&result.data.readOnly===true&&
  Array.isArray(result.data.items),'REVIEW_CONTRACT_INVALID');
 return result.data.items;
}
async function publicSmoke(browser){
 for(const [name,width,height] of VIEWS){
  const context=await browser.newContext({viewport:{width,height},
   serviceWorkers:'block',ignoreHTTPSErrors:false});
  try{
   const page=await context.newPage(),errors=[];
   page.on('pageerror',()=>errors.push(1));
   const response=await page.goto(SITE,{waitUntil:'networkidle',timeout:30000});
   check(response?.status()===200,'PWA_HTTP_NOT_200');
   await page.locator('header.app-global-header').waitFor({state:'visible',timeout:12000});
   check((await page.title()).startsWith('QDIP AutoDev'),'PWA_TITLE_INVALID');
   check(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),
    'HORIZONTAL_OVERFLOW');
   check(errors.length===0,'BROWSER_JS_ERROR');
   const unauthorized=await page.evaluate(async()=>{
    const status=await fetch('/v1/autodev/local/status',{cache:'no-store'});
    const pair=await fetch('/v1/autodev/local/pair',{
     method:'POST',headers:{'Content-Type':'application/json'},
     body:JSON.stringify({requestId:'123e4567-e89b-42d3-a456-426614174000'}),
    });
    // Only the response shape is returned to the test: never the body values.
    const shape=async response=>{
     try{
      const body=await response.json();
      return {status:response.status,ok:response.ok,
       code:typeof body?.code==='string'?body.code:null,
       keys:body&&typeof body==='object'&&!Array.isArray(body)?Object.keys(body):null};
     }catch{return {status:response.status,ok:response.ok,code:null,keys:null};}
    };
    return [await shape(status),await shape(pair)];
   });
   // A retired/disabled route is just as inaccessible as a role-denied route.
   // Require exact sanitized denial codes; generic 5xx is not a security PASS.
   // No session is a denial too: the BFF answers 401 NO_SESSION before it
   // reaches any role check, so 401 is accepted next to 403/404/405/503.
   const DENIAL_KEYS=new Set(['code','error','message','requestId']);
   const denied=r=>!r.ok&&r.keys!==null&&r.keys.every(k=>DENIAL_KEYS.has(k));
   const [statusReply,pairReply]=unauthorized;
   check(
    denied(statusReply)&&
    ((statusReply.status===401&&statusReply.code==='NO_SESSION')||
     statusReply.status===403||
     (statusReply.status===404&&statusReply.code==='NOT_FOUND'))&&
    denied(pairReply)&&
    ((pairReply.status===401&&pairReply.code==='NO_SESSION')||
     pairReply.status===403||
     (pairReply.status===405&&pairReply.code==='COMMAND_NOT_SUPPORTED')||
     (pairReply.status===503&&pairReply.code==='LOCAL_PAIRING_DISABLED')),
    'UNAUTHENTICATED_LOCAL_PAIRING_EXPOSED');
   console.log('AUTODEV_LOCAL_PAIR_AUTH_DENIAL_'+tag(name)+'=PASS');
   await screenshot(page,'smoke-'+name);
   console.log('AUTODEV_BROWSER_SMOKE_'+tag(name)+'=PASS');
  }finally{await context.close();}
 }
}
/** Reuse a real PKCE operator login when GitHub QA secrets are bound.
 * Never persist or log tokens. Railway can instead supply a pre-existing
 * storageState path, keeping all browser test assertions identical.
 */
async function pickerAuthContext(browser){
 const opts={viewport:{width:1440,height:900},
  serviceWorkers:'block',ignoreHTTPSErrors:false,acceptDownloads:false};
 if(typeof SESSION==='string'&&SESSION.length>0)
  return browser.newContext({...opts,storageState:SESSION});
 const username=process.env.QDIP_E2E_ZITADEL_TEST_LOGIN;
 const password=process.env.QDIP_E2E_ZITADEL_TEST_PASSWORD;
 check(typeof username==='string'&&username.length>0&&
  typeof password==='string'&&password.length>0,'EXISTING_OPERATOR_CREDENTIALS_REQUIRED');
 const context=await browser.newContext(opts);
 try{
  const page=await context.newPage();
  const start=await page.goto(SITE,{waitUntil:'domcontentloaded',timeout:30000});
  check(start?.status()===200,'OPERATOR_PWA_NOT_200');
  const login=page.locator('button.live-monitor__login');
  await login.waitFor({state:'visible',timeout:16000});
  let validPKCE=false;
  page.on('request',request=>{
   try{
    const url=new URL(request.url());
    if(url.pathname==='/oauth/v2/authorize' &&
       url.searchParams.get('code_challenge_method')==='S256'&&
       url.searchParams.get('redirect_uri')===SITE+'/auth/callback')
      validPKCE=true;
   }catch{}
  });
  await login.click();
  await page.waitForURL(url=>url.origin!==SITE,{timeout:30000});
  check(validPKCE,'OPERATOR_PKCE_INVALID');
  const find=async(selectors,timeout=13000)=>{
   const end=Date.now()+timeout;
   while(Date.now()<end){
    for(const selector of selectors){
     const field=page.locator(selector).first();
     if(await field.isVisible().catch(()=>false))return field;
    }
    await page.waitForTimeout(200);
   }
   return null;
  };
  const user=await find(['input[autocomplete="username"]','input[name="loginName"]',
   'input[name="loginname"]','input[name="email"]','input[type="email"]',
   'input[type="text"]']);
  check(user,'OPERATOR_USERNAME_MISSING');
  await user.fill(username);
  let pass=await find(['input[autocomplete="current-password"]',
   'input[type="password"]'],1200);
  if(!pass){
   await user.press('Enter');
   pass=await find(['input[autocomplete="current-password"]',
    'input[type="password"]']);
  }
  check(pass,'OPERATOR_PASSWORD_MISSING');
  await pass.fill(password);
  await pass.press('Enter'); // One login attempt; never retry with other identities.
  try{await page.waitForURL(url=>url.origin===SITE,{timeout:42000});}
  catch{throw Error('OPERATOR_REAL_LOGIN_OR_CALLBACK_BLOCKED');}
  const token=await page.evaluate(async()=>{
   const end=Date.now()+15000;
   while(Date.now()<end){
    for(let i=0;i<localStorage.length;i++){
     const key=localStorage.key(i);
     if(!key?.startsWith('oidc.user:'))continue;
     try{
      const data=JSON.parse(localStorage.getItem(key)||'{}');
      if(data.access_token)return data.access_token;
     }catch{}
    }
    await new Promise(resolve=>setTimeout(resolve,200));
   }
   return null;
  });
  check(typeof token==='string'&&token.length>20,'OPERATOR_OIDC_TOKEN_ABSENT');
  const monitor=await context.request.get(SITE+'/v1/autodev/monitor',{
   headers:{Authorization:'Bearer '+token,Origin:SITE,Accept:'application/json'},
   maxRedirects:0,timeout:16000
  });
  if(monitor.status()!==200){
   let role=false,audience=false;
   try{
    const payload=JSON.parse(Buffer.from(token.split('.')[1],'base64url').toString());
    const aud=payload.aud;
    const grants=payload['urn:zitadel:iam:org:project:394565917515719957:roles'];
    role=typeof grants?.autodev_operator?.['368555767923594379']==='string';
    audience=aud==='394565917515719957'||Array.isArray(aud)&&
     aud.includes('394565917515719957');
   }catch{}
   console.error('AUTODEV_OPERATOR_DIAGNOSTIC_HTTP='+monitor.status());
   console.error('AUTODEV_OPERATOR_DIAGNOSTIC_ROLE_PRESENT='+role);
   console.error('AUTODEV_OPERATOR_DIAGNOSTIC_AUDIENCE_PRESENT='+audience);
   throw Error('OPERATOR_MONITOR_ROLE_DENIED');
  }
  await page.close();
  console.log('AUTODEV_PICKER_REAL_ZITADEL_OPERATOR=PASS');
  return context;
 }catch(err){await context.close();throw err;}
}

/** Read-only UI acceptance against an authenticated AutoDev deployment.
 * No route interception, no mock UI and no privileged POSTs.
 */
async function pickerLayout(browser){
 const context=await pickerAuthContext(browser);
 try{
  for(const [name,width,height] of VIEWS){
   const page=await context.newPage(),errors=[],posts=[];
   page.setDefaultTimeout(15000);
   await page.setViewportSize({width,height});
   page.on('pageerror',()=>errors.push(1));
   page.on('request',req=>{
    if(req.method()==='POST'&&new URL(req.url()).pathname.startsWith('/v1/autodev/'))
     posts.push(1);
   });
   try{
    const response=await page.goto(SITE,{waitUntil:'networkidle',timeout:30000});
    check(response?.status()===200,'PWA_HTTP_NOT_200');
    const panel=page.locator('.live-monitor__actions');
    await panel.waitFor({state:'visible',timeout:20000});
    const selects=panel.locator('.portfolio__picker-select-label select');
    check(await selects.count()>=3,'PICKER_CONTROLS_NOT_RENDERED');
    const measurements=await selects.evaluateAll(elements=>elements.map(el=>{
     const css=getComputedStyle(el);
     const rect=el.getBoundingClientRect();
     return {appearance:css.appearance,paddingRight:css.paddingRight,
      backgroundImage:css.backgroundImage,backgroundPosition:css.backgroundPosition,
      width:rect.width,right:rect.right,viewport:innerWidth};
    }));
    check(measurements.every(x=>x.appearance==='none'&&x.paddingRight==='44px'&&
     x.backgroundImage.startsWith('url(')&&
     /18px/.test(x.backgroundPosition)&&x.right<=x.viewport+1),
     'PICKER_CHEVRON_INSET_WRONG');
    const details=panel.locator('details.portfolio__launch-unavailable');
    await details.waitFor({state:'visible',timeout:15000});
    check(!(await details.evaluate(el=>el.open)),'DISCLOSURE_NOT_COLLAPSED');
    const collapsed=await details.evaluate(el=>{
     const css=getComputedStyle(el),arrow=getComputedStyle(el.querySelector('summary'),'::after');
     return {padding:css.paddingBottom,chevronRight:arrow.right,height:el.getBoundingClientRect().height};
    });
    check(collapsed.padding==='0px'&&collapsed.chevronRight==='18px',
     'CLOSED_DISCLOSURE_SPACING_WRONG');
    await panel.screenshot({path:resolve(DIR,'picker-collapsed-'+name+'.png')});
    await details.locator('summary').click();
    check(await details.evaluate(el=>el.open),'DISCLOSURE_DID_NOT_OPEN');
    check(await details.evaluate(el=>getComputedStyle(el).paddingBottom)==='14px',
     'OPEN_DISCLOSURE_PADDING_MISSING');
    check(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),
     'HORIZONTAL_OVERFLOW');
    check(errors.length===0,'BROWSER_JS_ERROR');
    check(posts.length===0,'PICKER_LAYOUT_TRIGGERED_PRIVILEGED_POST');
    await panel.screenshot({path:resolve(DIR,'picker-expanded-'+name+'.png')});
    console.log('AUTODEV_PICKER_LAYOUT_'+tag(name)+'=PASS');
   }finally{await page.close();}
  }
 }finally{await context.close();}
}
async function recovery(browser){
 check(typeof SESSION==='string'&&SESSION.length>0,'EXISTING_SESSION_FILE_REQUIRED');
 check(/^rr388-[0-9a-f]{20}$/.test(RUN),'EXACT_RUN_ID_REQUIRED');
 if(MODE==='recovery-close')check(APPROVED===RUN,'EXACT_NO_CHARGE_APPROVAL_REQUIRED');
 const context=await browser.newContext({storageState:SESSION,
  viewport:{width:1440,height:900},serviceWorkers:'block',ignoreHTTPSErrors:false});
 try{
  const page=await context.newPage(),errors=[],posts=[];
  page.on('pageerror',()=>errors.push(1));
  page.on('request',request=>{
   if(request.method()==='POST'&&
     new URL(request.url()).pathname==='/v1/autodev/ai-attempts/cancel')
    posts.push(request);
  });
  const response=await page.goto(SITE,{waitUntil:'networkidle',timeout:30000});
  check(response?.status()===200,'PWA_HTTP_NOT_200');
  const before=await realReview(page);
  const target=before.find(item=>item.runId===RUN);
  check(target?.repository==='qdip-ai/qdip-core'&&target.issueNumber===388&&
   target.status==='OUTCOME_UNKNOWN'&&target.action==='CLOSE_CLAIMED_NO_RESULT'&&
   /^rr-pilot-attempt:[0-9a-f]{64}$/.test(target.key),'EXACT_CLAIM_NOT_ELIGIBLE');
  for(const [name,width,height] of VIEWS){
   await page.setViewportSize({width,height});
   const review=page.getByRole('button',{
    name:'Звірити AI-спробу для qdip-ai/qdip-core #388'});
   await review.waitFor({state:'visible',timeout:20000});
   await review.click();
   const entry=page.locator('.portfolio__command-review-entry').filter({hasText:RUN});
   await entry.waitFor({state:'visible',timeout:15000});
   await entry.getByRole('button',{name:'Завершити завислу спробу'}).click();
   const input=entry.getByRole('textbox',{name:'Точний runId для закриття'});
   const confirm=entry.getByRole('button',{name:'Підтвердити'});
   check(await confirm.isDisabled(),'EMPTY_RUN_ENABLED');
   await input.fill('rr388-'+'0'.repeat(20));
   check(await confirm.isDisabled(),'WRONG_RUN_ENABLED');
   await input.fill(RUN);
   check(await confirm.isEnabled(),'CORRECT_RUN_DISABLED');
   check(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),
    'HORIZONTAL_OVERFLOW');
   check(errors.length===0,'BROWSER_JS_ERROR');
   check(posts.length===0,'PREMATURE_CLOSURE_POST');
   await screenshot(page,'recovery-'+name);
   console.log('AUTODEV_BROWSER_RECOVERY_'+tag(name)+'=PASS');
   if(name!=='mobile-landscape')
    await entry.getByRole('button',{name:'Назад'}).click();
  }
  if(MODE==='recovery-read'){
   check(posts.length===0,'READ_ONLY_SENT_POST');
   return;
  }
  const entry=page.locator('.portfolio__command-review-entry').filter({hasText:RUN});
  const pending=page.waitForResponse(r=>
   new URL(r.url()).pathname==='/v1/autodev/ai-attempts/cancel'&&
   r.request().method()==='POST',{timeout:20000});
  await entry.getByRole('button',{name:'Підтвердити'}).click();
  const result=await pending;
  check(posts.length===1,'CLOSURE_MUST_SEND_ONE_POST');
  const sent=posts[0].postDataJSON();
  check(sent.attemptKey===target.key&&sent.runId===RUN&&
   sent.action==='CLOSE_CLAIMED_NO_RESULT'&&
   sent.confirmation==='NO_CHARGE_CONFIRMED:'+RUN&&
   sent.requestId===posts[0].headers()['idempotency-key'],
   'CLOSURE_REQUEST_INVALID');
  check(result.status()===200,'CLOSURE_HTTP_NOT_200');
  const receipt=await result.json();
  check(receipt.status==='CLOSED'&&receipt.attemptKey===target.key&&
   receipt.requestId===sent.requestId&&receipt.providerRetried===false&&
   receipt.auditPreserved===true&&receipt.operatorAssertedNoCharge===true,
   'CLOSURE_RECEIPT_INVALID');
  const remaining=await realReview(page);
  check(!remaining.some(item=>item.runId===RUN),'CLOSED_RUN_STILL_OPEN');
  check(errors.length===0,'BROWSER_JS_ERROR');
  console.log('AUTODEV_BROWSER_CLAIMED_CLOSE=PASS');
 }finally{await context.close();}
}
async function main(){
 check(['smoke','recovery-read','recovery-close','picker-layout'].includes(MODE),'INVALID_MODE');
 mkdirSync(DIR,{recursive:true});
 const browser=await chromium.launch({headless:true});
 try{
  if(MODE==='smoke')await publicSmoke(browser);
   else if(MODE==='picker-layout')await pickerLayout(browser);
  else await recovery(browser);
  console.log('AUTODEV_BROWSER_'+tag(MODE)+'=PASS');
 }finally{await browser.close();}
}
main().catch(error=>{
 console.error('AUTODEV_BROWSER_E2E=FAIL:'+safeError(error));
 process.exitCode=1;
});
