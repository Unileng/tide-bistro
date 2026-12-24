(() => {
  'use strict';
  const {file:bundle, keyId, email} = document.currentScript.dataset;
  const byId = id => document.getElementById(id);
  const gate = byId('gate');
  const pass = byId('pass');
  const enter = byId('enter');
  const status = byId('status');
  const worker = navigator.serviceWorker;
  const encoder = new TextEncoder();
  const b64url = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const decode = text => Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
  const digest = async bytes => [...new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))]
    .map(b => b.toString(16).padStart(2, '0')).join('');
  let identity, download, saved;
  class GateError extends Error {}

  function timeout(work, ms) {
    let timer;
    return Promise.race([work, new Promise((_, reject) => {
      timer = setTimeout(() => reject(Error('Timeout')), ms);
    })]).finally(() => clearTimeout(timer));
  }

  // Read the existing record and optionally add a new one in the SAME transaction.
  // If two fresh tabs race to enroll, both must end up using the winning pair.
  function record(db, name, value, replace = false) {
    return new Promise((resolve, reject) => {
      const tx = db.transaction('gate', value ? 'readwrite' : 'readonly');
      const store = tx.objectStore('gate');
      const get = store.get(name);
      let result;
      get.onsuccess = () => {
        result = get.result;
        if (value && (replace || !result)) {
          try { store.put(value, name); result = value; } catch { tx.abort(); }
        }
      };
      tx.onabort = () => reject(tx.error || Error('Storage unavailable'));
      tx.oncomplete = () => resolve(result);
    });
  }

  async function browserIdentity() {
    const db = await new Promise((resolve, reject) => {
      const req = indexedDB.open('tide-bistro-trial', 1);
      req.onupgradeneeded = () => req.result.createObjectStore('gate');
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
      req.onblocked = () => reject(Error('Storage blocked'));
    });
    db.onversionchange = () => db.close();
    let pair = await record(db, 'browser');
    if (!pair) {
      const candidate = await crypto.subtle.generateKey({
        name:'RSA-OAEP', modulusLength:2048, publicExponent:new Uint8Array([1,0,1]), hash:'SHA-256'
      }, false, ['unwrapKey']);
      await record(db, 'browser', candidate);
      pair = await record(db, 'browser');
    }
    if (!pair?.privateKey || pair.privateKey.extractable || !pair.privateKey.usages.includes('unwrapKey')) {
      throw Error('Invalid key storage');
    }
    const spki = await crypto.subtle.exportKey('spki', pair.publicKey);
    const device = (await digest(spki)).slice(0, 12);
    const slot = 'grant-' + keyId + '-' + device;
    return {db, slot, device, privateKey:pair.privateKey, request:'TBR1.' + keyId + '.' + device + '.' + b64url(spki),
      saved:await record(db, slot)};
  }

  function setupMail() {
    const manual = byId('manual');
    const request = byId('request');
    const address = byId('address');
    const hint = byId('mailHint');
    const help = byId('mailHelp');
    const text = byId('requestText');
    const originalHint = hint.textContent;
    // Include only the public request, never the form, game save or active URL.
    const subject = '《潮汐食堂》试玩口令申请';
    const body = '你好！我想申请体验《潮汐食堂》，请回复本浏览器的试玩口令。谢谢！\r\n\r\n申请码\r\n' + identity.request;
    request.href = 'mailto:' + email + '?subject=' + encodeURIComponent(subject) + '&body=' + encodeURIComponent(body);
    address.textContent = email;
    request.hidden = manual.hidden = manual.disabled = false;
    function expand(open) {
      hint.textContent = originalHint;
      help.hidden = !open;
      text.hidden = true;
      manual.setAttribute('aria-expanded', String(open));
    }
    request.addEventListener('click', () => expand(true));
    manual.addEventListener('click', () => expand(help.hidden));
    byId('copyEmail').addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(email);
        hint.textContent = '邮箱已复制，请同时附上申请内容';
      } catch {
        window.getSelection()?.selectAllChildren(address);
        hint.textContent = '请手动复制下方邮箱';
      }
    });
    byId('copyRequest').addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(body);
        text.hidden = true;
        hint.textContent = '已复制，请粘贴到邮件正文';
      } catch {
        text.value = body;
        text.hidden = false;
        text.focus();
        text.select();
        hint.textContent = '请手动复制下方申请内容';
      }
    });
  }

  function activation(text) {
    // Accept a whole reply and common mail line wraps, not just a single line.
    const clean = text.replace(/=\r?\n/g, '').replace(/[\s>\u200b\u00ad]/g, '');
    const tokens = clean.match(/TBA1\.[a-f0-9]{16}\.[a-f0-9]{12}\.[\w-]{342}/g);
    if (tokens?.length !== 1 || clean.split('TBA1.').length !== 2) throw new GateError('请粘贴一份完整的试玩口令');
    if (!identity) throw new GateError('请允许网站保存数据，再用原浏览器激活');
    const [, version, device] = tokens[0].split('.');
    if (version !== keyId) throw new GateError('口令版本已更换，请重新申请');
    if (device !== identity.device) throw new GateError('口令属于其他浏览器，请回到申请时的浏览器');
    return tokens[0];
  }

  async function unwrapGrant(code) {
    try {
      const field = code.split('.')[3];
      const ciphertext = decode(field);
      if (b64url(ciphertext) !== field) throw Error('Invalid encoding');
      return await crypto.subtle.unwrapKey('raw', ciphertext, identity.privateKey,
        'RSA-OAEP', 'AES-GCM', false, ['decrypt']);
    } catch {
      throw new GateError('口令无效，请在申请时的浏览器粘贴完整口令');
    }
  }

  async function bytesForGame() {
    const response = await fetch(bundle);
    if (!response.ok) throw Error('Download failed');
    const bytes = new Uint8Array(await response.arrayBuffer());
    if (new TextDecoder().decode(bytes.subarray(0, 8)) !== 'TIDEBIN3' ||
        bundle !== (await digest(bytes)).slice(0, 16) + '.bin') throw Error('Invalid download');
    return bytes;
  }

  async function unwrapOwner(password, bytes) {
    // The original password unwraps this build's content key without enrolling
    // or caching a grant. It also works when browser storage is unavailable.
    const secret = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveKey']);
    const owner = await crypto.subtle.deriveKey({
      name:'PBKDF2', salt:bytes.subarray(8, 24), iterations:600000, hash:'SHA-256'
    }, secret, {name:'AES-GCM', length:256}, false, ['unwrapKey']);
    try {
      return await crypto.subtle.unwrapKey('raw', bytes.subarray(36, 84), owner,
        {name:'AES-GCM', iv:bytes.subarray(24, 36)}, 'AES-GCM', false, ['decrypt']);
    } catch {
      throw new GateError('试玩口令不正确，请重新粘贴');
    }
  }

  async function unpack(bytes, key) {
    const zipped = await crypto.subtle.decrypt({name:'AES-GCM', iv:bytes.subarray(84, 96)}, key, bytes.subarray(96));
    const decoded = new Blob([zipped]).stream().pipeThrough(new DecompressionStream('gzip'));
    const data = new Uint8Array(await new Response(decoded).arrayBuffer());
    const start = 4 + new DataView(data.buffer).getUint32(0, true);
    const table = JSON.parse(new TextDecoder().decode(data.subarray(4, start)));
    const entries = new Map();
    let offset = start;
    for (const [name, type, size] of table) {
      entries.set(name, {type, body:data.subarray(offset, offset + size)});
      offset += size;
    }
    if (offset !== data.length || !entries.has('index.html')) throw Error('Invalid build');
    return entries;
  }

  async function connect() {
    await worker.register('./game-worker.js', {scope:'./'});
    await worker.ready;
    if (!worker.controller) await new Promise(resolve => worker.addEventListener('controllerchange', resolve, {once:true}));
  }

  function launch(files) {
    const html = new TextDecoder().decode(files.get('index.html').body);
    document.open();
    worker.addEventListener('message', event => {
      if (event.source !== worker.controller || event.data?.type !== 'game-file') return;
      const file = files.get(event.data.path);
      if (!file) return event.ports[0].postMessage(null);
      const body = file.body.slice();
      event.ports[0].postMessage({type:file.type, body}, [body.buffer]);
    });
    document.write(html);
    document.close();
  }

  async function openGame(input) {
    enter.disabled = pass.disabled = true;
    status.textContent = '正在打开食堂…';
    let code;
    try {
      const owner = /^[\w-]{24}$/.test(input);
      if (!owner) code = activation(input);
      const guestKey = code && await unwrapGrant(code);
      if (!download) download = bytesForGame();
      const bytes = await download;
      const key = guestKey || await unwrapOwner(input, bytes);
      const files = await unpack(bytes, key);
      await timeout(connect(), 15000);
      if (code && code !== saved) {
        try {
          await record(identity.db, identity.slot, code, true);
        } catch {
          throw new GateError('无法保存口令，请允许网站保存数据后重试');
        }
      }
      pass.value = '';
      download = null;
      identity?.db.close();
      launch(files);
    } catch (err) {
      if (!(err instanceof GateError)) download = null;
      if (err instanceof GateError && saved === input) saved = null;
      status.textContent = err instanceof GateError ? err.message : '加载失败，请检查网络或使用系统浏览器重试';
      enter.disabled = pass.disabled = false;
      pass.required = !saved;
      enter.textContent = saved ? '重新进入' : '进入小岛';
      if (pass.value) pass.select();
    }
  }

  gate.addEventListener('submit', event => {
    event.preventDefault();
    if (enter.disabled) return;
    const input = pass.value.trim() || saved;
    if (input) openGame(input);
  });

  async function init() {
    if (!worker || !crypto.subtle || !window.DecompressionStream) {
      status.textContent = '请用新版 Safari 或 Chrome 打开 HTTPS 试玩链接';
      return;
    }
    try {
      identity = await timeout(browserIdentity(), 10000);
      saved = identity.saved;
      byId('device').textContent = '浏览器 ' + identity.device.toUpperCase().match(/.{4}/g).join('-');
      if (email) setupMail();
    } catch {
      status.textContent = '当前浏览器无法保存授权，请开启网站存储或退出无痕模式';
    }
    if (saved) return openGame(saved);
    enter.disabled = false;
  }
  init();
})();
