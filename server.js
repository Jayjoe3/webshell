const fs = require('fs');
const path = require('path');
const http = require('http');
const crypto = require('crypto');
const express = require('express');
const { WebSocketServer } = require('ws');
const pty = require('node-pty');

// --- .env Loader & Watcher ---
const ENV_FILE_PATH = path.resolve(process.cwd(), '.env');

function parseDotEnv(content) {
  const parsed = {};
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;

    const eqIdx = line.indexOf('=');
    if (eqIdx === -1) continue;

    const key = line.slice(0, eqIdx).trim();
    let val = line.slice(eqIdx + 1).trim();

    // Strip matching surrounding single or double quotes
    if (
      (val.startsWith('"') && val.endsWith('"') && val.length >= 2) ||
      (val.startsWith("'") && val.endsWith("'") && val.length >= 2)
    ) {
      val = val.slice(1, -1);
    }

    if (key) {
      parsed[key] = val;
    }
  }
  return parsed;
}

function loadEnvFile(filePath = ENV_FILE_PATH) {
  if (!fs.existsSync(filePath)) return {};
  try {
    const content = fs.readFileSync(filePath, 'utf8');
    const parsed = parseDotEnv(content);
    for (const [k, v] of Object.entries(parsed)) {
      process.env[k] = v;
    }
    return parsed;
  } catch (err) {
    console.warn(`Warning: failed to read ${filePath}: ${err.message}`);
    return {};
  }
}

loadEnvFile();

// --- Parse CLI Arguments ---
// Supports: node server.js --username admin --password secret [--port 3000] [--host 127.0.0.1]
// Or positional: node server.js admin secret [port]
function parseArgs(argv) {
  const args = argv.slice(2);
  const opts = {
    username: null,
    password: null,
    port: null,
    host: null,
  };

  const positional = [];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if ((arg === '--username' || arg === '-u') && args[i + 1]) {
      opts.username = args[++i];
    } else if ((arg === '--password' || arg === '-p') && args[i + 1]) {
      opts.password = args[++i];
    } else if (arg === '--port' && args[i + 1]) {
      opts.port = Number(args[++i]);
    } else if (arg === '--host' && args[i + 1]) {
      opts.host = args[++i];
    } else if (!arg.startsWith('-')) {
      positional.push(arg);
    }
  }

  if (!opts.username && positional[0]) opts.username = positional[0];
  if (!opts.password && positional[1]) opts.password = positional[1];
  if (opts.port === null && positional[2] && !Number.isNaN(Number(positional[2]))) {
    opts.port = Number(positional[2]);
  }

  return opts;
}

const cliArgs = parseArgs(process.argv);

const config = {
  username:
    cliArgs.username ||
    process.env.WEBSHELL_USERNAME ||
    process.env.USERNAME ||
    null,
  password:
    cliArgs.password ||
    process.env.WEBSHELL_PASSWORD ||
    process.env.PASSWORD ||
    null,
  port:
    cliArgs.port ||
    Number(process.env.PORT) ||
    3000,
  host:
    cliArgs.host ||
    process.env.HOST ||
    '127.0.0.1',
};

// Watch .env on startup for credential changes (if no CLI override was passed)
function watchEnvFile(filePath = ENV_FILE_PATH) {
  let debounceTimer = null;
  const attach = () => {
    if (!fs.existsSync(filePath)) return;
    try {
      const watcher = fs.watch(filePath, (eventType) => {
        if (eventType === 'rename') {
          watcher.close();
          setTimeout(attach, 200);
          return;
        }
        clearTimeout(debounceTimer);
        debounceTimer = setTimeout(() => {
          loadEnvFile(filePath);
          if (!cliArgs.username) {
            config.username =
              process.env.WEBSHELL_USERNAME || process.env.USERNAME || config.username;
          }
          if (!cliArgs.password) {
            config.password =
              process.env.WEBSHELL_PASSWORD || process.env.PASSWORD || config.password;
          }
          console.log('Reloaded .env configuration.');
        }, 150);
      });
    } catch (_) {
      // Ignore watch errors on unsupported filesystems
    }
  };
  attach();
}

watchEnvFile();

if (!config.username || !config.password) {
  console.error(
    'Missing credentials. Set USERNAME & PASSWORD (or WEBSHELL_USERNAME & WEBSHELL_PASSWORD) in .env or pass:\n' +
      '  node server.js --username <user> --password <pass> [--port 3000] [--host 127.0.0.1]'
  );
  process.exit(1);
}

// --- Session & PTY State ---
const sessions = new Map();
const COOKIE_NAME = 'webshell_sid';

function parseCookies(cookieHeader = '') {
  return cookieHeader.split(';').reduce((acc, part) => {
    const idx = part.indexOf('=');
    if (idx > -1) {
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      acc[k] = decodeURIComponent(v);
    }
    return acc;
  }, {});
}

function timingSafeEqualStr(a, b) {
  const bufA = Buffer.from(String(a));
  const bufB = Buffer.from(String(b));
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function getSessionFromReq(req) {
  const cookies = parseCookies(req.headers.cookie);
  const sid = cookies[COOKIE_NAME];
  if (!sid || !sessions.has(sid)) return null;
  return { sid, session: sessions.get(sid) };
}

function destroySession(sid) {
  const session = sessions.get(sid);
  if (!session) return;
  for (const term of session.ptys.values()) {
    try { term.kill(); } catch (_) {}
  }
  session.ptys.clear();
  for (const ws of session.sockets) {
    try { ws.close(4001, 'Logged out'); } catch (_) {}
  }
  session.sockets.clear();
  sessions.delete(sid);
}

// --- Express App ---
const app = express();
app.use(express.json());

app.post('/api/login', (req, res) => {
  const { username, password } = req.body || {};
  if (
    typeof username === 'string' &&
    typeof password === 'string' &&
    timingSafeEqualStr(username, config.username) &&
    timingSafeEqualStr(password, config.password)
  ) {
    const sid = crypto.randomBytes(32).toString('hex');
    sessions.set(sid, {
      username,
      createdAt: Date.now(),
      ptys: new Map(),
      sockets: new Set(),
    });
    res.setHeader(
      'Set-Cookie',
      `${COOKIE_NAME}=${encodeURIComponent(sid)}; HttpOnly; SameSite=Lax; Path=/`
    );
    return res.json({ ok: true, username });
  }
  return res.status(401).json({ error: 'Invalid username or password' });
});

app.get('/api/me', (req, res) => {
  const found = getSessionFromReq(req);
  if (!found) return res.status(401).json({ authenticated: false });
  return res.json({ authenticated: true, username: found.session.username });
});

app.post('/api/logout', (req, res) => {
  const found = getSessionFromReq(req);
  if (found) {
    destroySession(found.sid);
  }
  res.setHeader(
    'Set-Cookie',
    `${COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0`
  );
  return res.json({ ok: true });
});

let server;
let wss;

function shutdownServer(reason = 'Terminated by user') {
  console.log(`\nShutting down webshell server (${reason})...`);
  for (const sid of Array.from(sessions.keys())) {
    for (const ws of sessions.get(sid).sockets) {
      try {
        ws.send(JSON.stringify({ type: 'server_shutdown', reason }));
      } catch (_) {}
    }
    destroySession(sid);
  }
  if (wss) {
    try { wss.close(); } catch (_) {}
  }
  if (server) {
    server.close(() => {
      process.exit(0);
    });
    setTimeout(() => process.exit(0), 2000).unref();
  } else {
    process.exit(0);
  }
}

app.post('/api/shutdown', (req, res) => {
  const found = getSessionFromReq(req);
  if (!found) return res.status(401).json({ error: 'Unauthorized' });
  res.json({ ok: true, message: 'Server terminating...' });
  setTimeout(() => shutdownServer(`Requested by ${found.session.username}`), 100);
});

app.get('/', (req, res) => {
  res.type('html').send(HTML_PAGE);
});

// --- HTTP + WebSocket Server ---
server = http.createServer(app);
wss = new WebSocketServer({ noServer: true });

server.on('upgrade', (req, socket, head) => {
  const found = getSessionFromReq(req);
  if (!found) {
    socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
    socket.destroy();
    return;
  }

  wss.handleUpgrade(req, socket, head, (ws) => {
    wss.emit('connection', ws, req, found.session);
  });
});

wss.on('connection', (ws, _req, session) => {
  session.sockets.add(ws);

  ws.on('message', (raw) => {
    let msg;
    try {
      msg = JSON.parse(raw.toString());
    } catch (_) {
      return;
    }

    const { type, tabId } = msg || {};
    if (!tabId || typeof tabId !== 'string') return;

    if (type === 'create') {
      if (session.ptys.has(tabId)) {
        try { session.ptys.get(tabId).kill(); } catch (_) {}
        session.ptys.delete(tabId);
      }

      const cols = Math.max(20, Math.min(400, Number(msg.cols) || 80));
      const rows = Math.max(5, Math.min(200, Number(msg.rows) || 24));
      const shellPath = process.platform === 'win32' ? 'cmd.exe' : '/bin/sh';

      const term = pty.spawn(shellPath, [], {
        name: 'xterm-256color',
        cols,
        rows,
        cwd: process.env.HOME || process.cwd(),
        env: {
          ...process.env,
          TERM: 'xterm-256color',
        },
      });

      session.ptys.set(tabId, term);

      term.onData((data) => {
        if (ws.readyState === ws.OPEN) {
          ws.send(JSON.stringify({ type: 'output', tabId, data }));
        }
      });

      term.onExit(({ exitCode, signal }) => {
        session.ptys.delete(tabId);
        if (ws.readyState === ws.OPEN) {
          ws.send(JSON.stringify({ type: 'exit', tabId, exitCode, signal }));
        }
      });
    } else if (type === 'input') {
      const term = session.ptys.get(tabId);
      if (term && typeof msg.data === 'string') {
        term.write(msg.data);
      }
    } else if (type === 'resize') {
      const term = session.ptys.get(tabId);
      const cols = Math.max(20, Math.min(400, Number(msg.cols) || 80));
      const rows = Math.max(5, Math.min(200, Number(msg.rows) || 24));
      if (term) {
        try { term.resize(cols, rows); } catch (_) {}
      }
    } else if (type === 'close') {
      const term = session.ptys.get(tabId);
      if (term) {
        try { term.kill(); } catch (_) {}
        session.ptys.delete(tabId);
      }
    }
  });

  ws.on('close', () => {
    session.sockets.delete(ws);
  });
});

process.on('SIGINT', () => shutdownServer('SIGINT'));
process.on('SIGTERM', () => shutdownServer('SIGTERM'));

server.listen(config.port, config.host, () => {
  console.log(`Webshell listening at http://${config.host}:${config.port}`);
  console.log(`Login user: "${config.username}"`);
});

// --- Browser UI ---
const HTML_PAGE = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Node Webshell (sh)</title>
  <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/css/xterm.css" />
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0d1117;
      color: #e6edf3;
      height: 100vh;
      display: flex;
      flex-direction: column;
      overflow: hidden;
    }
    #login-view {
      flex: 1;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px;
    }
    .login-card {
      width: 100%;
      max-width: 380px;
      background: #161b22;
      border: 1px solid #30363d;
      border-radius: 10px;
      padding: 28px;
      box-shadow: 0 12px 32px rgba(0, 0, 0, 0.45);
    }
    .login-card h1 { font-size: 1.25rem; margin-bottom: 6px; }
    .login-card p { font-size: 0.875rem; color: #8b949e; margin-bottom: 20px; }
    .field { margin-bottom: 14px; }
    .field label { display: block; font-size: 0.8rem; color: #c9d1d9; margin-bottom: 6px; }
    .field input {
      width: 100%;
      padding: 10px 12px;
      border-radius: 6px;
      border: 1px solid #30363d;
      background: #0d1117;
      color: #e6edf3;
      font-size: 0.95rem;
    }
    .field input:focus { outline: none; border-color: #58a6ff; }
    .btn {
      border: 1px solid #30363d;
      background: #21262d;
      color: #e6edf3;
      padding: 8px 14px;
      border-radius: 6px;
      font-size: 0.85rem;
      cursor: pointer;
      transition: background 0.15s, border-color 0.15s;
    }
    .btn:hover { background: #30363d; }
    .btn-primary {
      width: 100%;
      padding: 10px;
      background: #238636;
      border-color: #2ea043;
      color: #fff;
      font-weight: 600;
    }
    .btn-primary:hover { background: #2ea043; }
    .btn-danger {
      background: rgba(248, 81, 73, 0.15);
      border-color: rgba(248, 81, 73, 0.5);
      color: #ff7b72;
    }
    .btn-danger:hover { background: rgba(248, 81, 73, 0.28); }
    .error-msg {
      color: #ff7b72;
      font-size: 0.82rem;
      margin-top: 10px;
      min-height: 18px;
    }
    #shell-view {
      flex: 1;
      display: none;
      flex-direction: column;
      height: 100vh;
    }
    .topbar {
      height: 44px;
      background: #161b22;
      border-bottom: 1px solid #30363d;
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 0 10px;
      gap: 8px;
    }
    .tabs-bar {
      display: flex;
      align-items: center;
      gap: 6px;
      overflow-x: auto;
      flex: 1;
      scrollbar-width: thin;
    }
    .tab {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 6px 10px;
      border-radius: 6px;
      background: #0d1117;
      border: 1px solid #21262d;
      color: #8b949e;
      font-size: 0.8rem;
      cursor: pointer;
      white-space: nowrap;
      user-select: none;
    }
    .tab.active {
      background: #1f242c;
      border-color: #58a6ff;
      color: #e6edf3;
    }
    .tab-close {
      background: transparent;
      border: none;
      color: inherit;
      font-size: 0.95rem;
      line-height: 1;
      cursor: pointer;
      padding: 0 2px;
      border-radius: 4px;
    }
    .tab-close:hover { background: rgba(255,255,255,0.12); color: #fff; }
    .actions {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-shrink: 0;
    }
    .user-badge {
      font-size: 0.78rem;
      color: #8b949e;
      padding: 0 4px;
    }
    #terminals-container {
      flex: 1;
      position: relative;
      background: #0d1117;
      padding: 6px;
      overflow: hidden;
    }
    .terminal-pane {
      width: 100%;
      height: 100%;
      display: none;
    }
    .terminal-pane.active {
      display: block;
    }
  </style>
</head>
<body>
  <div id="login-view">
    <form class="login-card" id="login-form">
      <h1>Webshell Login</h1>
      <p>Authenticate to open an interactive <code>sh</code> session.</p>
      <div class="field">
        <label for="username">Username</label>
        <input id="username" name="username" type="text" autocomplete="username" required />
      </div>
      <div class="field">
        <label for="password">Password</label>
        <input id="password" name="password" type="password" autocomplete="current-password" required />
      </div>
      <button type="submit" class="btn btn-primary">Sign In</button>
      <div class="error-msg" id="login-error"></div>
    </form>
  </div>

  <div id="shell-view">
    <div class="topbar">
      <div class="tabs-bar" id="tabs-bar">
        <button type="button" class="btn" id="new-tab-btn" title="New Shell Tab">+ New Tab</button>
      </div>
      <div class="actions">
        <span class="user-badge" id="user-badge"></span>
        <button type="button" class="btn" id="logout-btn">Logout</button>
        <button type="button" class="btn btn-danger" id="terminate-btn">Terminate Server</button>
      </div>
    </div>
    <div id="terminals-container"></div>
  </div>

  <script src="https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/lib/xterm.js"></script>
  <script src="https://cdn.jsdelivr.net/npm/@xterm/addon-fit@0.10.0/lib/addon-fit.js"></script>
  <script>
    const loginView = document.getElementById('login-view');
    const shellView = document.getElementById('shell-view');
    const loginForm = document.getElementById('login-form');
    const loginError = document.getElementById('login-error');
    const userBadge = document.getElementById('user-badge');
    const tabsBar = document.getElementById('tabs-bar');
    const newTabBtn = document.getElementById('new-tab-btn');
    const logoutBtn = document.getElementById('logout-btn');
    const terminateBtn = document.getElementById('terminate-btn');
    const terminalsContainer = document.getElementById('terminals-container');

    let ws = null;
    let activeTabId = null;
    let tabCounter = 0;
    const tabs = new Map();

    function sendWs(payload) {
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify(payload));
      }
    }

    function fitTab(tab) {
      if (!tab || !tab.fitAddon || !tab.term) return;
      try {
        tab.fitAddon.fit();
        sendWs({
          type: 'resize',
          tabId: tab.id,
          cols: tab.term.cols,
          rows: tab.term.rows,
        });
      } catch (_) {}
    }

    function activateTab(tabId) {
      activeTabId = tabId;
      for (const [id, tab] of tabs.entries()) {
        const isActive = id === tabId;
        tab.tabEl.classList.toggle('active', isActive);
        tab.paneEl.classList.toggle('active', isActive);
        if (isActive) {
          requestAnimationFrame(() => {
            fitTab(tab);
            tab.term.focus();
          });
        }
      }
    }

    function closeTab(tabId) {
      const tab = tabs.get(tabId);
      if (!tab) return;

      sendWs({ type: 'close', tabId });
      tab.term.dispose();
      tab.paneEl.remove();
      tab.tabEl.remove();
      tabs.delete(tabId);

      if (activeTabId === tabId) {
        const remaining = Array.from(tabs.keys());
        if (remaining.length > 0) {
          activateTab(remaining[remaining.length - 1]);
        } else {
          activeTabId = null;
          createTab();
        }
      }
    }

    function createTab() {
      const id = 'tab-' + (++tabCounter) + '-' + Date.now().toString(36);
      const title = 'sh #' + tabCounter;

      const tabEl = document.createElement('div');
      tabEl.className = 'tab';
      tabEl.dataset.tabId = id;

      const labelSpan = document.createElement('span');
      labelSpan.textContent = title;
      labelSpan.addEventListener('click', () => activateTab(id));

      const closeBtn = document.createElement('button');
      closeBtn.type = 'button';
      closeBtn.className = 'tab-close';
      closeBtn.title = 'Close Tab';
      closeBtn.textContent = '×';
      closeBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        closeTab(id);
      });

      tabEl.appendChild(labelSpan);
      tabEl.appendChild(closeBtn);
      tabsBar.insertBefore(tabEl, newTabBtn);

      const paneEl = document.createElement('div');
      paneEl.className = 'terminal-pane';
      terminalsContainer.appendChild(paneEl);

      const term = new Terminal({
        cursorBlink: true,
        fontSize: 14,
        fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
        theme: {
          background: '#0d1117',
          foreground: '#e6edf3',
        },
      });

      const FitAddonCtor = window.FitAddon?.FitAddon;
      const fitAddon = FitAddonCtor ? new FitAddonCtor() : null;
      if (fitAddon) {
        term.loadAddon(fitAddon);
      }

      term.open(paneEl);
      term.onData((data) => {
        sendWs({ type: 'input', tabId: id, data });
      });

      tabs.set(id, { id, title, term, fitAddon, paneEl, tabEl });
      activateTab(id);

      requestAnimationFrame(() => {
        if (fitAddon) fitAddon.fit();
        sendWs({
          type: 'create',
          tabId: id,
          cols: term.cols,
          rows: term.rows,
        });
      });
    }

    function clearAllTabs() {
      for (const tab of tabs.values()) {
        tab.term.dispose();
        tab.paneEl.remove();
        tab.tabEl.remove();
      }
      tabs.clear();
      activeTabId = null;
    }

    function connectWebSocket() {
      if (ws) {
        try { ws.close(); } catch (_) {}
      }
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      ws = new WebSocket(proto + '//' + window.location.host);

      ws.addEventListener('open', () => {
        if (tabs.size === 0) {
          createTab();
        } else {
          for (const [id, tab] of tabs.entries()) {
            sendWs({
              type: 'create',
              tabId: id,
              cols: tab.term.cols,
              rows: tab.term.rows,
            });
          }
        }
      });

      ws.addEventListener('message', (event) => {
        let msg;
        try {
          msg = JSON.parse(event.data);
        } catch (_) {
          return;
        }
        if (msg.type === 'output') {
          const tab = tabs.get(msg.tabId);
          if (tab) tab.term.write(msg.data);
        } else if (msg.type === 'exit') {
          const tab = tabs.get(msg.tabId);
          if (tab) {
            tab.term.writeln('\\r\\n[Process exited with code ' + msg.exitCode + ']');
          }
        } else if (msg.type === 'server_shutdown') {
          showLogin('Server terminated: ' + (msg.reason || 'shutdown'));
        }
      });

      ws.addEventListener('close', (ev) => {
        if (ev.code === 4001) {
          showLogin('Session ended.');
        }
      });
    }

    function showShell(username) {
      loginError.textContent = '';
      userBadge.textContent = 'user: ' + username;
      loginView.style.display = 'none';
      shellView.style.display = 'flex';
      connectWebSocket();
    }

    function showLogin(message = '') {
      if (ws) {
        try { ws.close(); } catch (_) {}
        ws = null;
      }
      clearAllTabs();
      shellView.style.display = 'none';
      loginView.style.display = 'flex';
      loginError.textContent = message;
    }

    loginForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      loginError.textContent = '';
      const username = document.getElementById('username').value.trim();
      const password = document.getElementById('password').value;

      const res = await fetch('/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.ok) {
        document.getElementById('password').value = '';
        showShell(data.username);
      } else {
        loginError.textContent = data.error || 'Login failed';
      }
    });

    newTabBtn.addEventListener('click', () => createTab());

    logoutBtn.addEventListener('click', async () => {
      await fetch('/api/logout', { method: 'POST' }).catch(() => {});
      showLogin('Logged out.');
    });

    terminateBtn.addEventListener('click', async () => {
      const ok = window.confirm('Terminate the Node.js webshell server and close all active shells?');
      if (!ok) return;
      await fetch('/api/shutdown', { method: 'POST' }).catch(() => {});
      showLogin('Server terminated.');
    });

    window.addEventListener('resize', () => {
      const current = tabs.get(activeTabId);
      if (current) fitTab(current);
    });

    (async () => {
      const res = await fetch('/api/me').catch(() => null);
      if (res && res.ok) {
        const data = await res.json();
        showShell(data.username);
      } else {
        showLogin();
      }
    })();
  </script>
</body>
</html>`;
