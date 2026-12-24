(() => {
  'use strict';
  const bundle = document.currentScript.dataset.file;
  const gate = document.getElementById('gate');
  const pass = document.getElementById('pass');
  const enter = document.getElementById('enter');
  const status = document.getElementById('status');
  const worker = navigator.serviceWorker;
  let download;

  function setupMail(email) {
    const request = document.getElementById('request');
    if (!request || !email) return;
    const address = document.getElementById('address');
    const hint = document.getElementById('mailHint');
    const help = document.getElementById('mailHelp');
    const originalHint = hint.textContent;
    // Only use public, fixed text. Never include the password, URL or save data.
    const subject = '《潮汐食堂》试玩口令申请';
    const body = '你好！\r\n\r\n我想申请体验《潮汐食堂》，请将试玩口令回复到这封邮件。谢谢！';
    request.href = 'mailto:' + email + '?subject=' + encodeURIComponent(subject) + '&body=' + encodeURIComponent(body);
    address.textContent = email;
    request.hidden = false;
    request.addEventListener('click', () => {
      hint.textContent = originalHint;
      help.hidden = false;
    });
    document.getElementById('copyEmail').addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(email);
        hint.textContent = '已复制，请在邮件应用中发送申请';
      } catch {
        window.getSelection()?.selectAllChildren(address);
        hint.textContent = '请手动复制下方邮箱';
      }
    });
  }
  setupMail(document.currentScript.dataset.email);

  async function unpack(password) {
    const bytes = await download;
    const secret = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey({
      name: 'PBKDF2', salt: bytes.subarray(0, 16), iterations: 600000, hash: 'SHA-256'
    }, secret, {name:'AES-GCM', length:256}, false, ['decrypt']);
    const zipped = await crypto.subtle.decrypt({name:'AES-GCM', iv:bytes.subarray(16, 28)}, key, bytes.subarray(28));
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
    // Keep the decoded files in this tab only. Never put the password in the
    // address, query string, worker, caches, game save, or shared storage.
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

  gate.addEventListener('submit', async event => {
    event.preventDefault();
    if (enter.disabled || !pass.value.trim()) return;
    enter.disabled = true;
    status.textContent = '正在打开食堂…';
    try {
      if (!download) download = fetch(bundle).then(async response => {
        if (!response.ok) throw Error('Download failed');
        return new Uint8Array(await response.arrayBuffer());
      });
      const files = await unpack(pass.value.trim());
      pass.value = '';
      download = null;
      await Promise.race([connect(), new Promise((_, reject) => setTimeout(() => reject(Error('Timeout')), 15000))]);
      launch(files);
    } catch (err) {
      if (err.name === 'OperationError') {
        status.textContent = '口令不正确或下载不完整，请重试';
        pass.select();
      } else {
        download = null;
        status.textContent = '加载失败，请检查网络或使用系统浏览器打开';
      }
      enter.disabled = false;
    }
  });
  if (!worker || !crypto.subtle || !window.DecompressionStream) {
    status.textContent = '请用新版 Safari 或 Chrome 打开 HTTPS 试玩链接';
    enter.disabled = true;
  }
})();
