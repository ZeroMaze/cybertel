// CyberTel+ service worker. Three jobs, nothing else:
//  1. show a notification when our server sends a push ("someone opened your link" / "new message");
//  2. open the right link when that notification is tapped;
//  3. keep the last copy of the page and the call engine, so the installed app still opens when our server is out of reach.
// A push carries only {k: kind, id: link id}. The link itself (with its secret) and the texts were stored on this device
// by the page when notifications were switched on; they never travel through the server.
var SCOPE = self.registration.scope;
self.addEventListener('install', function () { self.skipWaiting(); });
self.addEventListener('activate', function (e) { e.waitUntil(self.clients.claim()); });
function kv(id) { return caches.open('ct-kv').then(function (c) { return c.match(SCOPE + '_kv/' + id); }).then(function (r) { return r ? r.json() : {}; }).catch(function () { return {}; }); }
self.addEventListener('push', function (e) {
  var d = {}; try { d = e.data ? e.data.json() : {}; } catch (x) { }
  // always show something: a browser that receives a push and shows nothing may cancel the subscription
  e.waitUntil(kv(d.id || '').then(function (L) {
    return self.registration.showNotification('CyberTel+', { body: (d.k == 'msg' ? L.m : L.j) || L.b || 'CyberTel+', icon: SCOPE + 'a/icon-192.png', badge: SCOPE + 'a/badge-96.png', tag: 'ct-' + (d.id || '') + (d.k || ''), renotify: true, data: { u: L.u || SCOPE, id: d.id || '' } });
  }));
});
self.addEventListener('notificationclick', function (e) {
  e.notification.close(); var d = e.notification.data || {};
  e.waitUntil(self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(function (list) {
    for (var i = 0; i < list.length; i++) if (d.id && list[i].url.indexOf(d.id) >= 0 && 'focus' in list[i]) return list[i].focus();
    return self.clients.openWindow(d.u || SCOPE);
  }));
});
self.addEventListener('fetch', function (e) {
  var r = e.request; if (r.method != 'GET') return; var u = new URL(r.url);
  if (u.origin != location.origin || u.pathname.indexOf('/api/') >= 0) return;
  if (r.mode == 'navigate') {
    // page: network first, saved copy when the network (or our server) is not there. One copy per language start page;
    // call links (/c/...) fall back to the saved start page, which reads the link from the address itself.
    var key = /\/c\//.test(u.pathname) ? SCOPE : u.origin + u.pathname;
    e.respondWith(fetch(r).then(function (res) {
      if (res.ok && !/\/c\//.test(u.pathname)) { var cp = res.clone(); caches.open('ct-page').then(function (c) { c.put(key, cp); }); }
      return res;
    }).catch(function () { return caches.open('ct-page').then(function (c) { return c.match(key).then(function (m) { return m || c.match(SCOPE); }); }).then(function (m) { return m || Response.error(); }); }));
  } else if (/\/a\/[^\/]+$/.test(u.pathname)) {
    // logo, icons, call engine (its address changes with every build): saved copy first
    e.respondWith(caches.open('ct-a').then(function (c) { return c.match(r).then(function (m) { return m || fetch(r).then(function (res) { if (res.ok) c.put(r, res.clone()); return res; }); }); }));
  }
});
