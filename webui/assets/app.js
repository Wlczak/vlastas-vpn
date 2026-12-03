'use strict';
(() => {
 let generated = null;
 let downloaded = false;
 const modal = document.getElementById('modal');
 const body = document.getElementById('dialog-body');
 function toast(message) { const el=document.getElementById('toast');el.textContent=message;el.hidden=false;clearTimeout(window.toastTimer);window.toastTimer=setTimeout(()=>el.hidden=true,5000); }
 function closeDialog(force=false) {
  if(!force && generated && body.querySelector('[data-client-config]') && !downloaded && !confirm('The private key has not been downloaded. Close and discard it?'))return;
  const refresh=!force&&(body.querySelector('[data-secret]')||body.querySelector('[data-client-config]'));const destination=body.querySelector('[data-client-config]')?'/devices':location.pathname+location.search;modal.close();body.replaceChildren();generated=null;downloaded=false;if(refresh)htmx.ajax('GET',destination,{target:'#app',select:'#app',swap:'outerHTML'});
 }
 function base64(bytes) { return btoa(String.fromCharCode(...new Uint8Array(bytes))); }
 function initContent() {
  const keyInput=body.querySelector("[name=public_key]");if(keyInput&&generated&&keyInput.value===generated.publicKey)keyInput.readOnly=true;
  const secret=document.querySelector('[data-secret]');if(secret&&secret.value.startsWith('/accept-invite'))secret.value=new URL(secret.value,location.origin).href;
  const invitation=document.getElementById('invitation-token');if(invitation){const token=new URLSearchParams(location.hash.slice(1)).get('token');if(token){invitation.value=token;history.replaceState(null,'',location.pathname);}}
  const config=body.querySelector('[data-client-config]');if(config){const local=generated&&generated.publicKey===config.dataset.publicKey;body.querySelector('[data-download-config]').hidden=!local;body.querySelector('[data-generated-only]').hidden=!local;body.querySelector('[data-existing-only]').hidden=!!local;}
 }
 document.addEventListener('click',async event=>{
  const target=event.target.closest('button,a');if(!target)return;
  if(target.matches('[aria-disabled=true]')){event.preventDefault();return;}
  if(target.matches('[data-close-dialog]'))closeDialog();
  if(target.matches('[data-finish-device]'))closeDialog();
  if(target.matches('[data-generate-key]')){
   const error=body.querySelector('[data-key-error]');error.hidden=true;target.disabled=true;
   try {
    if(!crypto.subtle)throw new Error('Key generation requires HTTPS or localhost. You can paste an existing public key instead.');
    const pair=await crypto.subtle.generateKey({name:'X25519'},true,['deriveBits']);
    const jwk=await crypto.subtle.exportKey('jwk',pair.privateKey);
    const publicKey=base64(await crypto.subtle.exportKey('raw',pair.publicKey));
    const privateKey=jwk.d.replace(/-/g,'+').replace(/_/g,'/');
    generated={publicKey,privateKey:privateKey+'='.repeat((4-privateKey.length%4)%4)};downloaded=false;
    const input=body.querySelector('[name=public_key]');input.value=publicKey;input.readOnly=true;target.textContent='Generate another key';
   }catch(e){error.textContent='This browser could not generate a WireGuard key. Use a current browser over HTTPS or paste an existing public key. '+(e.message||'');error.hidden=false;}finally{target.disabled=false;}
  }
  if(target.matches('[data-copy]')){
   const input=document.getElementById(target.dataset.copy);try{await navigator.clipboard.writeText(input.value);toast('Copied.');}catch{input.focus();input.select();toast('Select and copy the value manually.');}
  }
  if(target.matches('[data-download-config]')){
   const config=body.querySelector('[data-client-config]'),endpoint=document.getElementById('download-endpoint');
   if(!endpoint.reportValidity())return;
   if(!/^(?:[a-zA-Z0-9.-]+|\[[a-fA-F0-9:]+\]):[0-9]{1,5}$/.test(endpoint.value.trim())){toast('Use a hostname or IP address followed by the UDP port, such as vpn.example:51821.');return;}
   const port=Number(endpoint.value.trim().slice(endpoint.value.trim().lastIndexOf(':')+1));if(port<1||port>65535){toast('The UDP port must be 1–65535.');return;}
   if(!generated||generated.publicKey!==config.dataset.publicKey){toast('The client private key is no longer available.');return;}
   const text=`[Interface]\nPrivateKey = ${generated.privateKey}\nAddress = ${config.dataset.address}/32\nDNS = 1.1.1.1\nMTU = ${config.dataset.mtu}\n\n[Peer]\nPublicKey = ${config.dataset.serverKey}\nEndpoint = ${endpoint.value.trim()}\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n`;
   const deviceName=config.dataset.deviceName.replace(/[<>:"/\\|?*\u0000-\u001f\u007f]/g,'_').trim().replace(/[. ]+$/,'')||'device';
   const url=URL.createObjectURL(new Blob([text],{type:'text/plain'})),a=document.createElement('a');a.href=url;a.download=`${deviceName}_vlastasVPN.conf`;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);downloaded=true;toast('Configuration downloaded. Keep it private; it contains the client key.');
  }
 });
 document.addEventListener('input',event=>{
  const input=event.target;if(!input.matches('[data-filter-select]'))return;
  const select=document.getElementById(input.dataset.filterSelect);if(!select._options)select._options=Array.from(select.options).map(o=>({value:o.value,text:o.text}));
  const selected=select.value,query=input.value.toLowerCase();select.replaceChildren();for(const option of select._options){if(option.text.toLowerCase().includes(query)){const node=new Option(option.text,option.value);node.selected=option.value===selected;select.add(node);}}
 });
 document.addEventListener('submit',event=>{
  const submitter=event.submitter;
  if(submitter&&submitter.dataset.confirm&&!confirm(submitter.dataset.confirm)){event.preventDefault();event.stopImmediatePropagation();}
 },true);
 modal.addEventListener('cancel',event=>{event.preventDefault();closeDialog();});
 document.addEventListener('keydown',e=>{if(e.key==='Escape')document.querySelectorAll('.account-menu[open]').forEach(d=>d.open=false);});
 document.addEventListener('click',e=>{document.querySelectorAll('.account-menu[open]').forEach(d=>{if(!d.contains(e.target))d.open=false;});});
 window.addEventListener('beforeunload',event=>{if(generated&&!downloaded&&body.querySelector('[data-client-config]')){event.preventDefault();event.returnValue='';}});
 document.addEventListener('htmx:beforeSwap',event=>{if(event.detail.target.id==='app'&&generated&&!downloaded&&body.querySelector('[data-client-config]')&&!confirm('The private key has not been downloaded. Leave and discard it?'))event.detail.shouldSwap=false;});
 document.addEventListener('htmx:beforeRequest',event=>{if(event.detail.elt.matches('[data-poll]')&&(document.hidden||modal.open)){event.preventDefault();return;}if(event.detail.elt.matches('form'))event.detail.elt.querySelectorAll('button:not([type=button])').forEach(b=>b.disabled=true);});
 document.addEventListener('htmx:afterRequest',event=>{if(event.detail.elt.matches('form'))event.detail.elt.querySelectorAll('button:not([type=button])').forEach(b=>b.disabled=false);});
 document.addEventListener('htmx:afterSwap',event=>{
  if(event.detail.target.id==='dialog-body'){if(!modal.open)modal.showModal();const title=body.querySelector('#dialog-title');if(title)modal.setAttribute('aria-labelledby','dialog-title');}
  if(event.detail.target.id==='app')closeDialog(true);
  initContent();
 });
 document.addEventListener('htmx:responseError',event=>{toast(event.detail.xhr.status===403?'The form expired or permission was denied. Reload the page and try again.':'The request failed. Check your connection and try again.');});
 document.addEventListener('htmx:sendError',()=>toast('The server could not be reached. Your changes have not been confirmed.'));
 initContent();
})();
