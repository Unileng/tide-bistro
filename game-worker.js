'use strict';
self.addEventListener('install', event => event.waitUntil(self.skipWaiting()));
self.addEventListener('activate', event => event.waitUntil(self.clients.claim()));

async function serve(id, path) {
  // Resolve through the requesting document, never another player's open tab.
  const client = await self.clients.get(id);
  if (!client) return new Response(null, { status:403 });
  const {port1, port2} = new MessageChannel();
  const reply = new Promise(resolve => {
    const timer = setTimeout(() => resolve(null), 6000);
    port1.onmessage = event => { clearTimeout(timer); resolve(event.data); };
  });
  client.postMessage({type:'game-file', path}, [port2]);
  const file = await reply;
  port1.close();
  if (!file) return new Response(null, {status:404});
  return new Response(file.body, {headers:{
    'Content-Type':file.type, 'Cache-Control':'no-store', 'X-Content-Type-Options':'nosniff'
  }});
}

self.addEventListener('fetch', event => {
  const {request, clientId} = event;
  const root = self.registration.scope;
  if (!clientId || request.mode === 'navigate' || request.method !== 'GET' || !request.url.startsWith(root)) return;
  const path = request.url.slice(root.length).split('?')[0];
  if (/^(?:(?:assets|src|cocos-js)\/|(?:style\.css|index\.js|application\.js)$)/.test(path)) {
    event.respondWith(serve(clientId, path));
  }
});
