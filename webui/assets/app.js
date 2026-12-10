'use strict';
(() => {
 let generated = null;
 let downloaded = false;
 const modal = document.getElementById('modal');
 const body = document.getElementById('dialog-body');
 const polls = new WeakSet();
 function pausePoll(target) {
  return document.hidden || modal.open || target.querySelector(':focus-visible, form.htmx-request');
 }
 function toast(message) { const el=document.getElementById('toast');el.textContent=message;el.hidden=false;clearTimeout(window.toastTimer);window.toastTimer=setTimeout(()=>el.hidden=true,5000); }
 function closeDialog(force=false) {
  if(!force && generated && body.querySelector('[data-client-config]') && !downloaded && !confirm('The private key has not been downloaded. Close and discard it?'))return;
  const refresh=!force&&(body.querySelector('[data-secret]')||body.querySelector('[data-client-config]'));const destination=body.querySelector('[data-client-config]')?'/devices':location.pathname+location.search;modal.close();body.replaceChildren();generated=null;downloaded=false;if(refresh)htmx.ajax('GET',destination,{target:'#app',select:'#app',swap:'outerHTML'});
 }
 function base64(bytes) { return btoa(String.fromCharCode(...new Uint8Array(bytes))); }
 function initContent() {
  const keyInput=body.querySelector("[name=public_key]");if(keyInput&&generated&&!body.querySelector("[data-own-key]").checked)keyInput.value=generated.publicKey;
  const secret=document.querySelector('[data-secret]');if(secret&&secret.value.startsWith('/accept-invite'))secret.value=new URL(secret.value,location.origin).href;
  const invitation=document.getElementById('invitation-token');if(invitation){const token=new URLSearchParams(location.hash.slice(1)).get('token');if(token){invitation.value=token;history.replaceState(null,'',location.pathname);}}
  const config=body.querySelector('[data-client-config]');if(config){const local=generated&&generated.publicKey===config.dataset.publicKey;body.querySelector('[data-download-config]').hidden=!local;body.querySelector('[data-generated-only]').hidden=!local;body.querySelector('[data-existing-only]').hidden=!!local;}
 }
 document.addEventListener('click',async event=>{
  const target=event.target.closest('button,a');if(!target)return;
  if(target.matches('[aria-disabled=true]')){event.preventDefault();return;}
  if(target.matches('[data-close-dialog]'))closeDialog();
  if(target.matches('[data-finish-device]'))closeDialog();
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
 document.addEventListener('change',event=>{
  const checkbox=event.target;if(!checkbox.matches('[data-own-key]'))return;
  const form=checkbox.form,input=form.querySelector('[name=public_key]');
  form.querySelector('#own-key-field').hidden=!checkbox.checked;input.type=checkbox.checked?'text':'hidden';input.required=checkbox.checked;input.value='';generated=null;downloaded=false;
  form.querySelector('[data-key-error]').hidden=true;if(checkbox.checked)input.focus();
 });
 document.addEventListener('input',event=>{
  const input=event.target;if(!input.matches('[data-filter-select]'))return;
  const select=document.getElementById(input.dataset.filterSelect);if(!select._options)select._options=Array.from(select.options).map(o=>({value:o.value,text:o.text}));
  const selected=select.value,query=input.value.toLowerCase();select.replaceChildren();for(const option of select._options){if(option.text.toLowerCase().includes(query)){const node=new Option(option.text,option.value);node.selected=option.value===selected;select.add(node);}}
 });
 document.addEventListener('htmx:confirm',async event=>{
  const form=event.detail.elt,submitter=event.detail.triggeringEvent?.submitter;
  if(form.matches('[data-device-create]')&&!form.querySelector('[data-own-key]').checked&&!form.querySelector('[name=public_key]').value){
   event.preventDefault();
   if(form.dataset.generating)return;
   form.dataset.generating='true';if(submitter)submitter.disabled=true;
   const error=form.querySelector('[data-key-error]');error.hidden=true;
   try{
    if(!crypto.subtle)throw new Error('Key generation requires HTTPS or localhost.');
    const pair=await crypto.subtle.generateKey({name:'X25519'},true,['deriveBits']);
    const jwk=await crypto.subtle.exportKey('jwk',pair.privateKey);
    const publicKey=base64(await crypto.subtle.exportKey('raw',pair.publicKey));
    const privateKey=jwk.d.replace(/-/g,'+').replace(/_/g,'/');
    if(!form.isConnected||form.querySelector('[data-own-key]').checked)return;
    generated={publicKey,privateKey:privateKey+'='.repeat((4-privateKey.length%4)%4)};downloaded=false;
    form.querySelector('[name=public_key]').value=publicKey;
   }catch(e){error.textContent='Could not generate a key. Use HTTPS or localhost, or select “Use my own public key”.';error.hidden=false;}
   finally{delete form.dataset.generating;if(submitter)submitter.disabled=false;}
   if(form.isConnected&&form.querySelector('[name=public_key]').value)event.detail.issueRequest(true);
   return;
  }
 },true);
 document.addEventListener('submit',event=>{
  const submitter=event.submitter;
  if(submitter&&submitter.dataset.confirm&&!confirm(submitter.dataset.confirm)){event.preventDefault();event.stopImmediatePropagation();}
 },true);
 modal.addEventListener('cancel',event=>{event.preventDefault();closeDialog();});
 document.addEventListener('keydown',e=>{if(e.key==='Escape')document.querySelectorAll('.account-menu[open]').forEach(d=>d.open=false);});
 document.addEventListener('click',e=>{document.querySelectorAll('.account-menu[open]').forEach(d=>{if(!d.contains(e.target))d.open=false;});});
 window.addEventListener('beforeunload',event=>{if(generated&&!downloaded&&body.querySelector('[data-client-config]')){event.preventDefault();event.returnValue='';}});
 document.addEventListener('htmx:beforeSwap',event=>{
  const {target,xhr}=event.detail;
  if(polls.has(xhr)&&(!target.isConnected||pausePoll(target))){event.preventDefault();return;}
  if(target.id==='app'&&generated&&!downloaded&&body.querySelector('[data-client-config]')&&!confirm('The private key has not been downloaded. Leave and discard it?'))event.detail.shouldSwap=false;
 });
 document.addEventListener('htmx:beforeRequest',event=>{
  const {elt,xhr}=event.detail;
  if(elt.matches('[data-poll]')){
   if(pausePoll(elt)){event.preventDefault();return;}
   polls.add(xhr);
  }
  if(elt.matches('form'))elt.querySelectorAll('button:not([type=button])').forEach(b=>b.disabled=true);
 });
 document.addEventListener('htmx:afterRequest',event=>{if(event.detail.elt.matches('form'))event.detail.elt.querySelectorAll('button:not([type=button])').forEach(b=>b.disabled=false);});
 document.addEventListener('htmx:afterSwap',event=>{
  if(event.detail.target.id==='dialog-body'){if(!modal.open)modal.showModal();const title=body.querySelector('#dialog-title');if(title)modal.setAttribute('aria-labelledby','dialog-title');}
  if(event.detail.target.id==='app')closeDialog(true);
  initContent();
 });
 document.addEventListener('htmx:responseError',event=>{if(!polls.has(event.detail.xhr))toast(event.detail.xhr.status===403?'The form expired or permission was denied. Reload the page and try again.':'The request failed. Check your connection and try again.');});
 document.addEventListener('htmx:sendError',event=>{if(!polls.has(event.detail.xhr))toast('The server could not be reached. Your changes have not been confirmed.');});
 initContent();
})();
