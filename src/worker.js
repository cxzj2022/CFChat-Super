// 实时聊天室 Cloudflare 版：Worker + Durable Objects（SQLite 存储）
// 与 Belmo 版（Node + ws + 内存）协议基本一致，前端 public/ 原样复用。
// 附件（图片/文件/语音/表情）分块存进 Durable Object 的 SQLite，不用 R2，全程免绑卡。
//
// 2026-12-09 升级（fork cxzj2022/chatroom-cf，基于上游 52f34b7）：
//  1. 账号体系：进房必须先注册/登录账号（用户名+密码），昵称即账号名，防冒充；
//     登录成功发 7 天会话令牌（sessionStorage），站长密码登录同样只发令牌；
//  2. 房间密码只存加盐哈希（PBKDF2 10 万次），明文 passwordPlain 已删除，
//     旧房间（无盐 SHA-256 / 明文）首次用正确密码进入时自动迁移到加盐哈希；
//  3. 登录失败限流加锁定：账号/站长密码/房间密码连续 5 次失败锁定 15 分钟；
//  4. 站长密码不再存 localStorage：只在登录那一刻发给服务端，之后用会话令牌；
//  5. 有密码的房间全量端到端加密：文字、图片、文件、语音、表情、投票、公告都加密，
//     密钥由房间密码 PBKDF2 派生；无密码房间仍明文；
//  6. 建房须站长审核：普通账号提交申请，站长批准后房间才建立；
//  7. 撤回（本人消息 5 分钟内）与阅后即焚（发送后被他人阅读起按 TTL 自动删除）。
//  8. 密码自助与恢复：账号用户可在进房前改密码（验原密码，成功后作废全部旧会话并换发令牌）；
//     站长可在后台把任意账号密码重置为默认 123456（同时清除登录锁定、踢掉该账号在线连接）。
//  9. 单条加密消息：发送时可给某条文字消息单独设密码，对方输入密码才能查看（密码只在本地
//     用，服务端只存密文）；可与阅后即焚、撤回同时用——焚毁从对方真正解锁查看时才开始计时。
// 10. 房间公开/隐藏：公开房间人人可见（进房界面的房间列表会列出来）；隐藏房间不在列表显示，
//     只有站长、房主、管理员、已加入的成员或凭邀请链接能进；开关在房间设置里（站长/房主可改），
//     进房时登记成员（上限 500 人），成员重进不需要再邀请。
// 11. 附件保存位置：默认存 DO 的 SQLite（免费计划 5GB 总存储，站内另有每房 30MB /
//     全站 200MB 的裁剪上限）；站长可在后台切到 Telegram（Bot API 上传到机器人所在
//     的私人频道/群组，凭证走 Worker Secrets TG_BOT_TOKEN / TG_CHAT_ID），只影响
//     新上传的附件，旧附件仍保留在原处；Telegram 上传失败或未配置时自动回落 DO。

const MAX_HISTORY = 50;      // 每间房保留最近 50 条，新人进来能看到
const MAX_TEXT = 500;        // 单条消息最长 500 字
const MAX_ENC_TEXT = 4096;   // 加密消息密文（base64）上限
const MAX_NAME = 20;         // 昵称最长 20 字
const MAX_ROOM = 20;         // 房间名最长 20 字
const MAX_PASSWORD = 30;     // 房间密码最长 30 字
const MIN_INTERVAL = 500;    // 同一用户两条消息至少间隔 0.5 秒，防刷屏
const MAX_IMG = 500 * 1024;  // 图片 base64 字符串上限约 500KB（前端会先压缩）
const MAX_FILE = 4 * 1024 * 1024; // 文件/视频 base64 字符串上限约 4MB（约 3MB 文件）
const MAX_STICKER = 600 * 1024;   // 自定义表情包 base64 上限约 600KB（含 GIF）
const MAX_ROOM_BYTES = 30 * 1024 * 1024; // 每间房历史附件总占用上限约 30MB，超了删最旧的
const MAX_TOTAL_BYTES = 200 * 1024 * 1024; // 所有房间附件总占用上限约 200MB
const MAX_FILENAME = 80;     // 文件名最长 80 字
const MAX_AVATAR = 40 * 1024; // 自定义头像图片 base64 上限约 40KB（前端压到 96px）
const MAX_VOICE = 3 * 1024 * 1024; // 语音 base64 上限约 3MB
const MAX_DESC = 100;        // 房间简介最长 100 字
const EDIT_WINDOW = 5 * 60 * 1000; // 自己消息 5 分钟内可编辑
const LAZY_DATA = 50 * 1024; // 历史里超过 50KB 的附件进房时不带数据，点开再取（进房更快）
const MAX_ANNOUNCE = 200;    // 公告最长 200 字
const MAX_ANNOUNCEMENTS = 20; // 每间房保留最近 20 条公告
const MAX_ROOMS = 100;       // 房间数上限
const CHUNK_BYTES = 900 * 1000; // 附件分块大小（DO SQLite 单行上限 2MB，留足余量）

// ---- 账号与安全新增常量 ----
const MAX_USERNAME = 20;     // 账号名最长 20 字（3-20，字母/数字/下划线/中文）
const MIN_USERNAME = 3;
const MIN_ACCOUNT_PASSWORD = 6;  // 账号密码 6-64 位
const MAX_ACCOUNT_PASSWORD = 64;
const DEFAULT_RESET_PASSWORD = '123456'; // 站长重置用户密码后的默认密码
const AUTH_MAX_FAIL = 5;         // 连续失败 5 次锁定
const AUTH_WINDOW_MS = 10 * 60 * 1000; // 失败计数窗口 10 分钟
const AUTH_LOCK_MS = 15 * 60 * 1000;   // 锁定 15 分钟
const REGISTER_MAX_PER_IP_HOUR = 5;    // 每 IP 每小时最多注册 5 个账号
const SESSION_TTL_MS = 7 * 24 * 3600 * 1000; // 会话令牌有效 7 天
const MAX_PENDING_ROOMS = 50;    // 待审核建房申请上限
const MAX_PENDING_PER_USER = 3;  // 每人最多 3 个待审核申请
const RECALL_WINDOW = 5 * 60 * 1000; // 撤回窗口 5 分钟
const BURN_TTLS = [10, 30, 60, 120, 300]; // 阅后即焚可选秒数
const ENC_OVERHEAD = 1.5;        // 加密后 base64 体积膨胀系数，加密附件上限按此放宽

const enc = new TextEncoder();
const dec = new TextDecoder();

function now() {
  return new Date().toLocaleTimeString('zh-CN', { hour12: false, timeZone: 'Asia/Shanghai' });
}

function todayStr() {
  return new Date().toLocaleDateString('zh-CN', { timeZone: 'Asia/Shanghai' });
}

function summaryOf(entry) {
  if (entry.enc) return '[加密消息]';
  if (entry.type === 'msg') return String(entry.text || '').slice(0, 80);
  if (entry.type === 'img') return '[图片]';
  if (entry.type === 'sticker') return '[表情]';
  if (entry.type === 'file') return '[文件] ' + (entry.fileName || '');
  return '';
}

function defaultSettings() {
  // 默认：可看历史，可发文本/图片/链接/文件，所有人可邀请；房主可逐项关掉
  return { showHistory: true, allowText: true, allowImage: true, allowLink: true, allowFile: true, inviteMode: 'all', desc: '', slowMode: 0, keepDays: 7, hidden: false };
}

function cleanMentions(msg) {
  if (!Array.isArray(msg.mentions)) return null;
  const list = msg.mentions.map((n) => String(n || '').slice(0, MAX_NAME)).filter(Boolean).slice(0, 5);
  return list.length ? list : null;
}

function cleanReplyTo(msg) {
  if (!msg.replyTo || typeof msg.replyTo !== 'object') return null;
  const r = {
    id: Number(msg.replyTo.id) || 0,
    name: String(msg.replyTo.name || '').slice(0, MAX_NAME),
    text: String(msg.replyTo.text || '').slice(0, 100),
  };
  // 加密引用：text 为密文时保留 enc/iv 字段透传，前端解密后展示
  if (msg.replyTo.enc === true && typeof msg.replyTo.iv === 'string') {
    r.enc = true;
    r.iv = String(msg.replyTo.iv).slice(0, 64);
    r.text = String(msg.replyTo.text || '').slice(0, MAX_ENC_TEXT);
  }
  return (r.name || r.text) ? r : null;
}

function cleanAvatar(v) {
  const s = String(v || '');
  if (s.startsWith('data:image/') && s.length <= MAX_AVATAR) return s;
  if (s && s.length <= 8) return s; // emoji 头像
  return '';
}

function decodeEntities(s) {
  return s.replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#0?39;/g, "'");
}

function hexOf(buf) {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function sha256Hex(text) {
  return hexOf(await crypto.subtle.digest('SHA-256', enc.encode(text)));
}

function randomHex(bytes) {
  return hexOf(crypto.getRandomValues(new Uint8Array(bytes)).buffer);
}

function b64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToB64(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin);
}

// ---- 密码哈希（PBKDF2 10 万次，账号密码与房间密码共用）----
async function hashPassword(password, saltHex) {
  const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const salt = new Uint8Array(saltHex.match(/.{2}/g).map((h) => parseInt(h, 16)));
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' }, base, 256);
  return hexOf(bits);
}

function validUsername(name) {
  return typeof name === 'string' && name.length >= MIN_USERNAME && name.length <= MAX_USERNAME
    && /^[\u4e00-\u9fa5A-Za-z0-9_]+$/.test(name);
}

// ================= Worker 入口 =================
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.headers.get('Upgrade') === 'websocket' || url.pathname.startsWith('/media/')) {
      const id = env.CHAT.idFromName('global');
      return env.CHAT.get(id).fetch(request);
    }
    if (url.pathname === '/health') {
      return new Response('ok', { headers: { 'Content-Type': 'text/plain' } });
    }
    // 其余路径交给静态资源（public/）：/、/index.html、/manifest.json、/icon-*.png、/bg.jpg、/lame.min.js
    return env.ASSETS.fetch(request);
  },
};

// ================= Durable Object：聊天室主体 =================
export class ChatRoom {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
    this.sitePassword = env.SITE_PASSWORD || '';
    this.rooms = new Map(); // 房间名 -> 房间状态（不含连接，连接靠 getWebSockets + attachment）
    this.msgSeq = 0;
    this.previewCache = new Map();
    this.hmacKey = null;
    this.accounts = new Map();   // 用户名 -> { salt, hash, createdAt }
    this.sessions = new Map();   // sha256(令牌) -> { username, role, createdAt, expiresAt }
    this.pendingRooms = [];      // 待审核建房申请 [{ id, room, pwSalt, pwHash, encSalt, requester, createdAt }]
    this.attempts = new Map();   // 限流计数 key -> { count, firstAt, lockedUntil }
    this.bannedUsers = new Set(); // 被站长封禁的账号名
    this.siteSettings = { storageBackend: 'do' }; // 附件保存位置：'do' = DO SQLite（默认），'telegram' = Telegram
    this.tgBase = (env.TG_API_BASE || 'https://api.telegram.org').replace(/\/$/, ''); // Bot API 地址（可自建，用于本地测试）
    this.sql = ctx.storage.sql;
    this.sql.exec('CREATE TABLE IF NOT EXISTS chunks (msg_id INTEGER NOT NULL, idx INTEGER NOT NULL, data BLOB NOT NULL, PRIMARY KEY (msg_id, idx))');
    this.ctx.blockConcurrencyWhile(async () => {
      await this.load();
      const alarm = await this.ctx.storage.getAlarm();
      if (!alarm) await this.ctx.storage.setAlarm(Date.now() + 3600000);
    });
  }

  // ---------- 持久化 ----------
  async load() {
    // 注意：meta 只在建房/发消息时才写入；如果在 meta 缺失时直接 return，
    // 账号、会话、待审核、限流记录会全部丢掉（DO 休眠唤醒后重新 load 即触发）。
    // 表现为：注册当时能进，换个标签页登录就报“用户名或密码不对”，重复注册也不拒绝。
    const meta = await this.ctx.storage.get('meta');
    if (meta) {
      this.msgSeq = meta.msgSeq || 0;
      const keys = (meta.rooms || []).map((n) => 'room:' + n);
      if (keys.length) {
        const stored = await this.ctx.storage.get(keys);
        for (const name of meta.rooms || []) {
          const room = stored.get('room:' + name);
          if (room) {
            // 成员补登记：进房时登记是新加的，老成员（尤其只进过房、没发过言的）
            // 靠历史记录补——发消息的人、投票的人、房主、管理员；每次加载都合并，
            // 这样补登逻辑升级后老房间也能补上。仍无记录的（进过房但既没发言也没投票），
            // 隐藏后需凭邀请链接重新进一次，之后就记住了。
            const seen = new Set(Array.isArray(room.members) ? room.members : []);
            for (const e of room.history || []) {
              if (e.senderUser) seen.add(e.senderUser);
              if (e.by) seen.add(e.by);
              if (e.votes) for (const arr of Object.values(e.votes)) for (const n of arr || []) seen.add(n);
            }
            if (room.ownerName) seen.add(room.ownerName);
            for (const n of room.admins || []) seen.add(n);
            room.members = [...seen].filter(Boolean).slice(-500);
            this.rooms.set(name, room);
          }
        }
      }
    }
    const accounts = await this.ctx.storage.get('accounts');
    if (accounts) for (const [k, v] of Object.entries(accounts)) this.accounts.set(k, v);
    const sessions = await this.ctx.storage.get('sessions');
    if (sessions) {
      const nowMs = Date.now();
      for (const [k, v] of Object.entries(sessions)) {
        if (v.expiresAt > nowMs) this.sessions.set(k, v);
      }
    }
    const pending = await this.ctx.storage.get('pending_rooms');
    if (Array.isArray(pending)) this.pendingRooms = pending;
    const attempts = await this.ctx.storage.get('login_attempts');
    if (attempts) for (const [k, v] of Object.entries(attempts)) this.attempts.set(k, v);
    const banned = await this.ctx.storage.get('banned_users');
    if (Array.isArray(banned)) this.bannedUsers = new Set(banned);
    const ss = await this.ctx.storage.get('site_settings');
    if (ss && typeof ss === 'object') this.siteSettings = { storageBackend: ss.storageBackend === 'telegram' ? 'telegram' : 'do' };
  }

  async persistSiteSettings() {
    await this.ctx.storage.put('site_settings', this.siteSettings);
  }

  async persistMeta() {
    await this.ctx.storage.put('meta', { msgSeq: this.msgSeq, rooms: [...this.rooms.keys()] });
  }

  async persistRoom(name) {
    const room = this.rooms.get(name);
    if (room) await this.ctx.storage.put('room:' + name, room);
  }

  async persistAll(name) {
    if (name) await this.persistRoom(name);
    await this.persistMeta();
  }

  async persistAccounts() {
    await this.ctx.storage.put('accounts', Object.fromEntries(this.accounts));
  }

  async persistSessions() {
    await this.ctx.storage.put('sessions', Object.fromEntries(this.sessions));
  }

  async persistPending() {
    await this.ctx.storage.put('pending_rooms', this.pendingRooms);
  }

  async persistAttempts() {
    // 只保留 1 小时内的计数记录，避免无限增长
    const cutoff = Date.now() - 3600000;
    for (const [k, v] of [...this.attempts.entries()]) {
      if ((v.lockedUntil || 0) < cutoff && (v.firstAt || 0) < cutoff) this.attempts.delete(k);
    }
    await this.ctx.storage.put('login_attempts', Object.fromEntries(this.attempts));
  }

  async persistBannedUsers() {
    await this.ctx.storage.put('banned_users', [...this.bannedUsers]);
  }

  // ---------- 限流与锁定 ----------
  // 返回 null = 放行；返回字符串 = 拒绝原因（锁定提示）
  checkLock(key) {
    const rec = this.attempts.get(key);
    if (!rec) return null;
    const nowMs = Date.now();
    if (rec.lockedUntil && nowMs < rec.lockedUntil) {
      const mins = Math.max(1, Math.ceil((rec.lockedUntil - nowMs) / 60000));
      return `失败次数过多，已锁定，请 ${mins} 分钟后再试`;
    }
    if (nowMs - (rec.firstAt || 0) > AUTH_WINDOW_MS) {
      this.attempts.delete(key); // 窗口过期，清零
      return null;
    }
    return null;
  }

  async recordFail(key) {
    const nowMs = Date.now();
    const rec = this.attempts.get(key) || { count: 0, firstAt: nowMs, lockedUntil: 0 };
    if (nowMs - (rec.firstAt || 0) > AUTH_WINDOW_MS) {
      rec.count = 0;
      rec.firstAt = nowMs;
      rec.lockedUntil = 0;
    }
    rec.count += 1;
    if (rec.count >= AUTH_MAX_FAIL) rec.lockedUntil = nowMs + AUTH_LOCK_MS;
    this.attempts.set(key, rec);
    await this.persistAttempts();
    return rec;
  }

  async clearFail(key) {
    if (this.attempts.delete(key)) await this.persistAttempts();
  }

  // ---------- 会话令牌 ----------
  async issueSession(username, role) {
    const token = randomHex(32);
    const tokenHash = await sha256Hex(token);
    const nowMs = Date.now();
    this.sessions.set(tokenHash, { username: username || '', role, createdAt: nowMs, expiresAt: nowMs + SESSION_TTL_MS });
    await this.persistSessions();
    return token;
  }

  async verifySession(token) {
    if (!token || typeof token !== 'string') return null;
    const tokenHash = await sha256Hex(token);
    const sess = this.sessions.get(tokenHash);
    if (!sess) return null;
    if (sess.expiresAt <= Date.now()) {
      this.sessions.delete(tokenHash);
      await this.persistSessions();
      return null;
    }
    return sess;
  }

  async revokeSession(token) {
    if (!token) return;
    const tokenHash = await sha256Hex(token);
    if (this.sessions.delete(tokenHash)) await this.persistSessions();
  }

  // ---------- 房间密码（加盐哈希） ----------
  // 新格式：room.pwSalt + room.pwHash（PBKDF2）；旧格式 passwordHash（无盐 SHA-256）/ passwordPlain（明文）
  async setRoomPasswordHash(room, password) {
    if (!password) {
      room.pwSalt = null;
      room.pwHash = null;
    } else {
      room.pwSalt = randomHex(16);
      room.pwHash = await hashPassword(password, room.pwSalt);
    }
    delete room.passwordHash;
    delete room.passwordPlain;
  }

  roomHasPassword(room) {
    return !!(room.pwHash || room.passwordHash || room.passwordPlain);
  }

  // 有密码的房间 = 加密房间（文字/图片/文件/语音/投票/公告全加密）
  roomIsEncrypted(room) {
    return this.roomHasPassword(room);
  }

  ensureEncSalt(room) {
    if (!room.encSalt) room.encSalt = randomHex(16);
    return room.encSalt;
  }

  // 校验房间密码；旧格式验证通过后自动迁移到加盐哈希并删除明文。返回 true/false
  async checkRoomPassword(room, password) {
    const pw = String(password || '');
    if (room.pwHash && room.pwSalt) {
      return (await hashPassword(pw, room.pwSalt)) === room.pwHash;
    }
    // 旧格式兼容：无盐 SHA-256 或明文，验证通过即迁移
    let ok = false;
    if (room.passwordHash) ok = (await sha256Hex(pw)) === room.passwordHash;
    else if (room.passwordPlain) ok = pw === room.passwordPlain;
    if (ok) {
      await this.setRoomPasswordHash(room, pw);
      this.ensureEncSalt(room);
    }
    return ok;
  }

  // ---------- 附件分块存取（SQLite） ----------
  storeData(msgId, dataUrl) {
    const bytes = enc.encode(dataUrl);
    this.sql.exec('DELETE FROM chunks WHERE msg_id = ?', msgId);
    for (let i = 0, idx = 0; i < bytes.length; i += CHUNK_BYTES, idx++) {
      this.sql.exec('INSERT INTO chunks (msg_id, idx, data) VALUES (?, ?, ?)', msgId, idx, bytes.subarray(i, i + CHUNK_BYTES));
    }
  }

  readData(msgId) {
    const rows = this.sql.exec('SELECT data FROM chunks WHERE msg_id = ? ORDER BY idx', msgId).toArray();
    if (!rows.length) return null;
    let total = 0;
    const parts = rows.map((r) => {
      const u8 = r.data instanceof ArrayBuffer ? new Uint8Array(r.data) : new Uint8Array(r.data);
      total += u8.length;
      return u8;
    });
    const all = new Uint8Array(total);
    let off = 0;
    for (const p of parts) { all.set(p, off); off += p.length; }
    return dec.decode(all);
  }

  deleteData(msgId) {
    try { this.sql.exec('DELETE FROM chunks WHERE msg_id = ?', msgId); } catch {}
  }

  // ---------- 附件保存到 Telegram（站长可选；默认仍为 DO SQLite） ----------
  // 凭证走 Worker Secrets（TG_BOT_TOKEN、TG_CHAT_ID），只在服务端用，绝不发给前端；
  // 切换只影响新上传的附件，旧附件仍保留在原处；上传失败或未配置时自动回落 DO。
  tgConfigured() {
    return !!(this.env.TG_BOT_TOKEN && this.env.TG_CHAT_ID);
  }

  async tgApi(path, body, timeoutMs) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs || 15000);
    try {
      const init = { method: 'POST', signal: ctrl.signal };
      if (body instanceof FormData) init.body = body;
      else if (body !== undefined) { init.body = typeof body === 'string' ? body : JSON.stringify(body); init.headers = { 'Content-Type': 'application/json' }; }
      const res = await fetch(this.tgBase + '/bot' + this.env.TG_BOT_TOKEN + path, init);
      const json = await res.json().catch(() => null);
      if (!json || json.ok !== true) throw new Error((json && json.description) || ('Telegram HTTP ' + res.status));
      return json.result;
    } finally { clearTimeout(timer); }
  }

  async tgUpload(entry, dataUrl, roomName) {
    // dataUrl: data:<mime>;base64,<b64>；返回 { fileId, messageId, mime, fileName }
    const m = /^data:([^;,]+);base64,(.*)$/s.exec(dataUrl || '');
    if (!m) throw new Error('附件格式不对');
    const mime = m[1];
    const bytes = b64ToBytes(m[2]);
    const fileName = entry.fileName || (entry.type === 'voice' ? ('voice-' + entry.id + '.ogg') : entry.type === 'img' ? ('image-' + entry.id + '.jpg') : ('file-' + entry.id));
    const fd = new FormData();
    fd.append('chat_id', String(this.env.TG_CHAT_ID));
    fd.append('document', new Blob([bytes], { type: mime }), fileName);
    fd.append('caption', 'chatroom-cf ' + roomName + ' #' + entry.id);
    const result = await this.tgApi('/sendDocument', fd, 30000);
    if (!result || !result.document || !result.document.file_id) throw new Error('Telegram 未返回 file_id');
    return { fileId: result.document.file_id, messageId: result.message_id, mime, fileName };
  }

  async tgDownload(entry) {
    // 经 getFile 取下载地址，再下载原始字节，拼回 data URL
    const info = await this.tgApi('/getFile', { file_id: entry.tgFileId }, 10000);
    if (!info || !info.file_path) throw new Error('Telegram 未返回文件路径');
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 30000);
    try {
      const res = await fetch(this.tgBase + '/file/bot' + this.env.TG_BOT_TOKEN + '/' + info.file_path, { signal: ctrl.signal });
      if (!res.ok) throw new Error('Telegram 下载失败 HTTP ' + res.status);
      const buf = new Uint8Array(await res.arrayBuffer());
      return 'data:' + (entry.tgMime || 'application/octet-stream') + ';base64,' + bytesToB64(buf);
    } finally { clearTimeout(timer); }
  }

  async readDataAsync(entry) {
    if (!entry) return null;
    if (entry.store === 'tg') {
      try { return await this.tgDownload(entry); } catch { return null; }
    }
    return this.readData(entry.id);
  }

  async deleteMedia(entry) {
    if (!entry || !entry.dataLen) return;
    if (entry.store === 'tg') {
      // 删掉频道里的那条消息（尽力而为；删失败也不影响本地删除）。
      // 注意：Telegram 服务器上文件本身可能仍保留，但 file_id 已丢弃，应用内再也取不到；
      // 如需严格销毁（阅后即焚），请用 DO 保存。
      if (entry.tgMessageId) {
        try { await this.tgApi('/deleteMessage', { chat_id: String(this.env.TG_CHAT_ID), message_id: entry.tgMessageId }, 8000); } catch {}
      }
      return;
    }
    this.deleteData(entry.id);
  }

  // ---------- 令牌（与 Belmo 版完全相同的算法） ----------
  async getHmacKey() {
    if (!this.hmacKey) {
      this.hmacKey = await crypto.subtle.importKey('raw', enc.encode(this.sitePassword || 'no-site-password'), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    }
    return this.hmacKey;
  }

  async hmac16(text) {
    const key = await this.getHmacKey();
    return hexOf(await crypto.subtle.sign('HMAC', key, enc.encode(text))).slice(0, 16);
  }

  inviteToken(room) { return this.hmac16(room); }
  mediaTokenFor(id) { return this.hmac16('media:' + id); }

  // ---------- 连接与成员 ----------
  att(ws) { return ws.deserializeAttachment() || {}; }
  setAtt(ws, patch) { ws.serializeAttachment({ ...this.att(ws), ...patch }); }

  membersOf(roomName) {
    return this.ctx.getWebSockets().filter((s) => this.att(s).room === roomName);
  }

  canInviteOf(room, a) {
    if (a.isOwner || a.isAdmin) return true;
    if (room.settings.inviteMode === 'admins') return false;
    return !room.inviteBanned.includes(a.name);
  }

  memberList(roomName, room) {
    return this.membersOf(roomName).map((s) => {
      const a = this.att(s);
      return { id: a.uid, name: a.name, avatar: a.avatar || '', owner: !!a.isOwner, admin: !!a.isAdmin, canInvite: this.canInviteOf(room, a) };
    });
  }

  send(ws, obj) {
    try { ws.send(JSON.stringify(obj)); } catch {}
  }

  roomBroadcast(roomName, obj) {
    const data = JSON.stringify(obj);
    for (const s of this.membersOf(roomName)) { try { s.send(data); } catch {} }
  }

  sendMembers(roomName, room) {
    this.roomBroadcast(roomName, { type: 'members', list: this.memberList(roomName, room), count: this.membersOf(roomName).length });
  }

  sendBanned(roomName, room) {
    const data = JSON.stringify({ type: 'banned', list: [...room.banned] });
    for (const s of this.membersOf(roomName)) {
      const a = this.att(s);
      if (a.isOwner || a.isAdmin) { try { s.send(data); } catch {} }
    }
  }

  sendRole(room, ws) {
    const a = this.att(ws);
    this.send(ws, { type: 'role', isAdmin: !!a.isAdmin, canInvite: this.canInviteOf(room, a) });
  }

  sendPendingToAdmins() {
    const list = this.pendingRooms.map((p) => ({ id: p.id, room: p.room, requester: p.requester, createdAt: p.createdAt }));
    const data = JSON.stringify({ type: 'pendingRooms', list });
    for (const s of this.ctx.getWebSockets()) {
      if (this.att(s).authVia === 'site') { try { s.send(data); } catch {} }
    }
  }

  // 历史条目 -> 发给前端的格式（内部字段 dataLen 不外泄；data 按需从 SQLite 或 Telegram 取回）
  async wireEntry(entry, withData) {
    const out = { ...entry };
    delete out.dataLen;
    // Telegram 内部引用（file_id、消息 id 等）不发给前端，客户端不需要，也避免外泄；
    // store（do/tg）保留，前端可据此显示来源、测试可据此断言。
    delete out.tgFileId;
    delete out.tgMessageId;
    delete out.tgMime;
    delete out.tgFileName;
    if (entry.dataLen) {
      out.data = withData ? (await this.readDataAsync(entry) || '') : '';
      if (!withData) out.lazy = true;
    }
    return out;
  }

  // ---------- 历史与预算（与 Belmo 版相同的裁剪规则） ----------
  async pushHistory(roomName, room, entry, dataUrl) {
    room.lastActive = Date.now();
    entry.id = ++this.msgSeq;
    if (dataUrl) {
      entry.dataLen = dataUrl.length;
      entry.mediaToken = await this.mediaTokenFor(entry.id);
      // 保存位置：站长选 Telegram 且已配好凭证时传 Telegram，失败或未配置则回落 DO
      if (this.siteSettings.storageBackend === 'telegram' && this.tgConfigured()) {
        try {
          const up = await this.tgUpload(entry, dataUrl, roomName);
          entry.store = 'tg';
          entry.tgFileId = up.fileId;
          entry.tgMessageId = up.messageId;
          entry.tgMime = up.mime;
          entry.tgFileName = up.fileName;
        } catch (e) {
          entry.store = 'do';
          this.storeData(entry.id, dataUrl);
        }
      } else {
        entry.store = 'do';
        this.storeData(entry.id, dataUrl);
      }
    }
    entry.date = todayStr();
    entry.ts = Date.now();
    // 阅后即焚：房内已有其他在线成员时，发送即开始计时；否则等有人进房读到再计时。
    // 单条加密消息例外：没解锁等于没读到，计时等对方真正解锁查看时才开始（viewBurn）。
    if (entry.burnTtl && !entry.pEnc) {
      const othersOnline = this.membersOf(roomName).some((s) => this.att(s).uid !== entry.senderUid);
      if (othersOnline) entry.burnAfter = Date.now() + entry.burnTtl * 1000;
    }
    room.history.push(entry);
    while (room.history.length > MAX_HISTORY) {
      const removed = room.history.shift();
      if (removed.dataLen) await this.deleteMedia(removed);
    }
    // DO 占用只算存在 DO 里的附件（Telegram 的不占 DO 空间，不参与裁剪）
    const doBytes = (e) => (e.store === 'tg' ? 0 : (e.dataLen || 0));
    let bytes = room.history.reduce((s, e) => s + doBytes(e), 0);
    while (bytes > MAX_ROOM_BYTES && room.history.length > 1) {
      const removed = room.history.shift();
      if (removed.dataLen) await this.deleteMedia(removed);
      bytes -= doBytes(removed);
    }
    // 全局附件上限：超了从最旧的消息开始删（跨房间；只算 DO 部分）
    let total = 0;
    for (const r of this.rooms.values()) for (const e of r.history) total += doBytes(e);
    const trimmedRooms = new Set();
    while (total > MAX_TOTAL_BYTES) {
      let oldestRoom = null, oldestName = null, oldestTs = Infinity;
      for (const [n, r] of this.rooms) {
        if (r.history.length > 1 && (r.history[0].ts || 0) < oldestTs) { oldestTs = r.history[0].ts || 0; oldestRoom = r; oldestName = n; }
      }
      if (!oldestRoom) break;
      const removed = oldestRoom.history.shift();
      trimmedRooms.add(oldestName);
      if (removed.dataLen) { await this.deleteMedia(removed); total -= doBytes(removed); }
    }
    for (const n of trimmedRooms) if (n !== roomName) await this.persistRoom(n);
    await this.persistAll(roomName);
    await this.armBurnAlarm();
    return entry;
  }

  // ---------- 链接预览 ----------
  isPrivateHost(host) {
    if (this.env.PREVIEW_ALLOW_PRIVATE === '1') return false;
    return /^(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|\[::1\])/.test(host) || host.endsWith('.local');
  }

  async fetchPreview(url) {
    if (this.previewCache.has(url)) return this.previewCache.get(url);
    let result = null;
    try {
      const u = new URL(url);
      if (!/^https?:$/.test(u.protocol) || this.isPrivateHost(u.hostname)) return null;
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 5000);
      const res = await fetch(url, { signal: ctrl.signal, redirect: 'follow', headers: { 'User-Agent': 'Mozilla/5.0 (compatible; ChatPreview/1.0)' } });
      clearTimeout(timer);
      const ct = res.headers.get('content-type') || '';
      if (ct.includes('text/html') && res.body) {
        const reader = res.body.getReader();
        const chunks = [];
        let total = 0;
        while (total < 200 * 1024) {
          const { done, value } = await reader.read();
          if (done) break;
          chunks.push(value);
          total += value.length;
        }
        try { await reader.cancel(); } catch {}
        const all = new Uint8Array(total);
        let off = 0;
        for (const c of chunks) { all.set(c, off); off += c.length; }
        const html = dec.decode(all);
        const get = (prop) => {
          const m = html.match(new RegExp('<meta[^>]+(?:property|name)=["\']' + prop + '["\'][^>]+content=["\']([^"\']*)["\']', 'i'))
            || html.match(new RegExp('<meta[^>]+content=["\']([^"\']*)["\'][^>]+(?:property|name)=["\']' + prop + '["\']', 'i'));
          return m ? decodeEntities(m[1]) : '';
        };
        let title = get('og:title');
        if (!title) {
          const t = html.match(/<title[^>]*>([^<]*)<\/title>/i);
          title = t ? decodeEntities(t[1].trim()) : '';
        }
        let image = get('og:image');
        if (image) { try { image = new URL(image, url).href; } catch { image = ''; } }
        const desc = get('og:description') || get('description');
        if (title || image) {
          result = { url, title: title.slice(0, 120), image, desc: desc.slice(0, 160), domain: u.hostname };
        }
      }
    } catch { result = null; }
    if (this.previewCache.size > 200) this.previewCache.clear();
    this.previewCache.set(url, result);
    return result;
  }

  rateLimited(ws, room) {
    const a = this.att(ws);
    const t = Date.now();
    let interval = MIN_INTERVAL;
    if (room && !a.isOwner && !a.isAdmin && room.settings.slowMode > 0) {
      interval = Math.max(interval, room.settings.slowMode * 1000);
    }
    if (a.lastMsgAt && t - a.lastMsgAt < interval) return true;
    this.setAtt(ws, { lastMsgAt: t });
    return false;
  }

  // 空房过期清理：每小时扫一次（alarm），空房超过保留天数就删除
  async sweepExpiredRooms() {
    const nowMs = Date.now();
    let changed = false;
    for (const [name, r] of this.rooms) {
      if (this.membersOf(name).length === 0 && nowMs - (r.lastActive || 0) > (r.settings.keepDays || 7) * 86400000) {
        for (const e of r.history) if (e.dataLen) await this.deleteMedia(e);
        this.rooms.delete(name);
        await this.ctx.storage.delete('room:' + name);
        changed = true;
      }
    }
    if (changed) await this.persistMeta();
  }

  // 阅后即焚：删除到期的焚毁消息，并广播删除
  async sweepBurned() {
    const nowMs = Date.now();
    let nextAt = 0;
    for (const [name, room] of this.rooms) {
      const expired = room.history.filter((e) => e.burnTtl && e.burnAfter && e.burnAfter <= nowMs);
      if (expired.length) {
        const ids = new Set(expired.map((e) => e.id));
        for (const e of expired) if (e.dataLen) await this.deleteMedia(e);
        room.history = room.history.filter((e) => !ids.has(e.id));
        await this.persistRoom(name);
        for (const e of expired) this.roomBroadcast(name, { type: 'burned', msgId: e.id });
      }
      for (const e of room.history) {
        if (e.burnTtl && e.burnAfter && e.burnAfter > nowMs) {
          if (!nextAt || e.burnAfter < nextAt) nextAt = e.burnAfter;
        }
      }
    }
    return nextAt;
  }

  async armBurnAlarm() {
    let nextAt = 0;
    for (const room of this.rooms.values()) {
      for (const e of room.history) {
        if (e.burnTtl && e.burnAfter && e.burnAfter > Date.now()) {
          if (!nextAt || e.burnAfter < nextAt) nextAt = e.burnAfter;
        }
      }
    }
    const current = await this.ctx.storage.getAlarm();
    const hourly = Date.now() + 3600000;
    const target = nextAt ? Math.min(nextAt, hourly) : hourly;
    if (!current || target < current) await this.ctx.storage.setAlarm(target);
  }

  async alarm() {
    await this.sweepExpiredRooms();
    const nextBurn = await this.sweepBurned();
    const target = nextBurn ? Math.min(nextBurn, Date.now() + 3600000) : Date.now() + 3600000;
    await this.ctx.storage.setAlarm(target);
  }

  // ---------- HTTP：/media 媒体播放 ----------
  async fetch(request) {
    const url = new URL(request.url);
    if (request.headers.get('Upgrade') === 'websocket') {
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);
      this.ctx.acceptWebSocket(server);
      // 短域名代理转发真实 IP：只有携带正确 PROXY_SECRET 的请求才信任 X-Real-IP，
      // 否则用 CF-Connecting-IP（直接访问时），防止伪造 IP 绕过注册/登录限流。
      const proxySecret = request.headers.get('X-Proxy-Secret') || '';
      const forwardedIp = request.headers.get('X-Real-IP') || '';
      const ip = (this.env.PROXY_SECRET && proxySecret && proxySecret === this.env.PROXY_SECRET && forwardedIp)
        ? forwardedIp
        : (request.headers.get('CF-Connecting-IP') || '');
      server.serializeAttachment({
        uid: crypto.randomUUID(),
        ip,
        authed: !this.sitePassword,
        authVia: 'none', // 'site'=站长密码登录 'account'=账号登录 'invite'=邀请链接 'none'=未设站点密码
        inviteRoom: null,
        username: '',
        name: '', avatar: '', room: null, isOwner: false, isAdmin: false, lastMsgAt: 0, kicked: false,
      });
      this.send(server, { type: 'hello', needAuth: !!this.sitePassword });
      return new Response(null, { status: 101, webSocket: client });
    }
    if (url.pathname.startsWith('/media/')) return this.serveMedia(url, request);
    return new Response('404', { status: 404, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
  }

  async serveMedia(url, request) {
    const id = decodeURIComponent(url.pathname.slice(7));
    const token = url.searchParams.get('t') || '';
    let entry = null;
    for (const room of this.rooms.values()) {
      entry = room.history.find((h) => String(h.id) === id) || null;
      if (entry) break;
    }
    if (entry && token !== (await this.mediaTokenFor(entry.id))) entry = null;
    // 加密附件只存密文：/media 直接放行会把密文当成正常音频/文件播出，必须拒绝，
    // 前端通过 WebSocket 取密文、本地解密后再用 blob 播放/下载。
    if (entry && entry.enc) {
      return new Response('encrypted', { status: 403, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
    }
    const dataUrl = entry && entry.dataLen ? await this.readDataAsync(entry) : null;
    const m = dataUrl ? /^data:([^;,]+);base64,(.*)$/s.exec(dataUrl) : null;
    if (!m) {
      return new Response('not found', { status: 404, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
    }
    let buf;
    try { buf = b64ToBytes(m[2]); } catch { return new Response('not found', { status: 404 }); }
    const range = request.headers.get('range');
    const rm = range ? /bytes=(\d*)-(\d*)/.exec(range) : null;
    if (rm) {
      let start = rm[1] ? parseInt(rm[1], 10) : 0;
      let end = rm[2] ? parseInt(rm[2], 10) : buf.length - 1;
      if (start > end || start >= buf.length) {
        return new Response(null, { status: 416, headers: { 'Content-Range': 'bytes */' + buf.length } });
      }
      end = Math.min(end, buf.length - 1);
      return new Response(buf.subarray(start, end + 1), {
        status: 206,
        headers: { 'Content-Type': m[1], 'Content-Range': 'bytes ' + start + '-' + end + '/' + buf.length, 'Accept-Ranges': 'bytes', 'Content-Length': String(end - start + 1) },
      });
    }
    const headers = { 'Content-Type': m[1], 'Content-Length': String(buf.length), 'Accept-Ranges': 'bytes', 'Cache-Control': 'private, max-age=3600' };
    if (url.search.includes('dl=1')) {
      const ext = m[1] === 'audio/wav' ? 'wav' : m[1] === 'audio/mp4' ? 'm4a' : m[1].startsWith('video/') ? 'mp4' : m[1].startsWith('audio/') ? 'mp3' : 'bin';
      const base = entry.type === 'voice' ? '语音' : 'media';
      const asciiBase = entry.type === 'voice' ? 'voice' : 'media';
      headers['Content-Disposition'] = 'attachment; filename="' + asciiBase + '.' + ext + '"; filename*=UTF-8\'\'' + encodeURIComponent(base + '.' + ext);
    }
    return new Response(buf, { status: 200, headers });
  }

  // ---------- WebSocket 消息处理 ----------
  async webSocketMessage(ws, raw) {
    let msg;
    try { msg = JSON.parse(typeof raw === 'string' ? raw : dec.decode(raw)); } catch { return; }
    const a = this.att(ws);
    const ip = a.ip || '';

    const failAuth = async (key, message) => {
      await this.recordFail(key);
      this.send(ws, { type: 'auth-error', message });
    };

    // ---- 账号注册：首次登录必须创建账号密码 ----
    if (msg.type === 'register') {
      const username = String(msg.username || '').trim();
      const password = String(msg.password || '');
      if (!validUsername(username)) {
        this.send(ws, { type: 'auth-error', message: '用户名需 3-20 位，只能用中文、字母、数字、下划线' });
        return;
      }
      if (password.length < MIN_ACCOUNT_PASSWORD || password.length > MAX_ACCOUNT_PASSWORD) {
        this.send(ws, { type: 'auth-error', message: `账号密码需 ${MIN_ACCOUNT_PASSWORD}-${MAX_ACCOUNT_PASSWORD} 位` });
        return;
      }
      if (this.bannedUsers.has(username)) {
        this.send(ws, { type: 'auth-error', message: '该用户名不可注册' });
        return;
      }
      if (this.accounts.has(username)) {
        this.send(ws, { type: 'auth-error', message: '用户名已被注册，请直接登录' });
        return;
      }
      // 每 IP 每小时最多注册 5 个账号
      const regKey = 'reg:' + (ip || 'unknown');
      const regRec = this.attempts.get(regKey);
      if (regRec && Date.now() - (regRec.firstAt || 0) < 3600000 && regRec.count >= REGISTER_MAX_PER_IP_HOUR) {
        this.send(ws, { type: 'auth-error', message: '注册太频繁，请一小时后再试' });
        return;
      }
      const salt = randomHex(16);
      const hash = await hashPassword(password, salt);
      this.accounts.set(username, { salt, hash, createdAt: Date.now() });
      await this.persistAccounts();
      if (regRec && Date.now() - (regRec.firstAt || 0) < 3600000) regRec.count += 1;
      else this.attempts.set(regKey, { count: 1, firstAt: Date.now(), lockedUntil: 0 });
      await this.persistAttempts();
      const token = await this.issueSession(username, 'account');
      this.setAtt(ws, { authed: true, authVia: 'account', username, name: username });
      this.send(ws, { type: 'auth-ok', authVia: 'account', username, sessionToken: token });
      return;
    }

    // ---- 账号登录（限流 + 锁定）----
    if (msg.type === 'login') {
      const username = String(msg.username || '').trim();
      const password = String(msg.password || '');
      const userKey = 'login:user:' + username;
      const ipKey = 'login:ip:' + (ip || 'unknown');
      const lockMsg = this.checkLock(userKey) || this.checkLock(ipKey);
      if (lockMsg) {
        this.send(ws, { type: 'auth-error', message: lockMsg });
        return;
      }
      const acct = this.accounts.get(username);
      let ok = false;
      if (acct && !this.bannedUsers.has(username)) {
        ok = (await hashPassword(password, acct.salt)) === acct.hash;
      }
      if (!ok) {
        await this.recordFail(userKey);
        await this.recordFail(ipKey);
        // 不透露账号是否存在，统一返回
        this.send(ws, { type: 'auth-error', message: this.bannedUsers.has(username) ? '该账号已被封禁' : '用户名或密码不对' });
        return;
      }
      await this.clearFail(userKey);
      await this.clearFail(ipKey);
      const token = await this.issueSession(username, 'account');
      this.setAtt(ws, { authed: true, authVia: 'account', username, name: username });
      this.send(ws, { type: 'auth-ok', authVia: 'account', username, sessionToken: token });
      return;
    }

    // ---- 会话令牌登录（重连用，密码不落盘）----
    if (msg.type === 'auth-session') {
      const sess = await this.verifySession(String(msg.token || ''));
      if (!sess) {
        this.send(ws, { type: 'auth-error', message: '登录已过期，请重新登录' });
        return;
      }
      if (sess.role === 'site') {
        this.setAtt(ws, { authed: true, authVia: 'site', username: '', name: a.name || '站长' });
        this.send(ws, { type: 'auth-ok', authVia: 'site', username: '', isSiteAdmin: true, sessionToken: String(msg.token || '') });
      } else {
        if (!this.accounts.has(sess.username) || this.bannedUsers.has(sess.username)) {
          this.send(ws, { type: 'auth-error', message: '账号不可用，请重新登录' });
          return;
        }
        this.setAtt(ws, { authed: true, authVia: 'account', username: sess.username, name: sess.username });
        this.send(ws, { type: 'auth-ok', authVia: 'account', username: sess.username, sessionToken: String(msg.token || '') });
      }
      return;
    }

    // ---- 退出登录 ----
    if (msg.type === 'logout') {
      await this.revokeSession(String(msg.token || ''));
      this.setAtt(ws, { authed: false, authVia: 'none', username: '', name: '', room: null, isOwner: false, isAdmin: false });
      this.send(ws, { type: 'logged-out' });
      return;
    }

    // ---- 站长密码登录（限流 + 锁定；密码只用来校验一次，随后只用会话令牌）----
    if (msg.type === 'auth') {
      const siteKey = 'site:' + (ip || 'unknown');
      const lockMsg = this.checkLock(siteKey);
      if (lockMsg) {
        this.send(ws, { type: 'auth-error', message: lockMsg });
        return;
      }
      if (this.sitePassword && String(msg.password || '') === this.sitePassword) {
        await this.clearFail(siteKey);
        const token = await this.issueSession('', 'site');
        this.setAtt(ws, { authed: true, authVia: 'site', inviteRoom: null });
        this.send(ws, { type: 'auth-ok', authVia: 'site', username: '', isSiteAdmin: true, sessionToken: token });
      } else {
        await failAuth(siteKey, '站点密码不对');
      }
      return;
    }

    // ---- 邀请链接登录：必须先有账号（注册/登录），再凭邀请进指定房间 ----
    if (msg.type === 'auth-invite') {
      if (a.authVia !== 'account' && a.authVia !== 'site') {
        this.send(ws, { type: 'auth-error', message: '请先创建账号或登录，再用邀请链接进房' });
        return;
      }
      const roomName = String(msg.room || '').trim().slice(0, MAX_ROOM);
      if (roomName && String(msg.token || '') === (await this.inviteToken(roomName))) {
        this.setAtt(ws, { authed: true, authVia: 'invite', inviteRoom: roomName });
        this.send(ws, { type: 'auth-ok', authVia: 'invite', username: a.username || '' });
      } else {
        this.send(ws, { type: 'auth-error', message: '邀请链接无效' });
      }
      return;
    }

    // ---- 站长封禁账号 ----
    if (msg.type === 'banUser') {
      if (a.authVia !== 'site') return;
      const target = String(msg.username || '').trim();
      if (!target) return;
      this.bannedUsers.add(target);
      await this.persistBannedUsers();
      for (const s of this.ctx.getWebSockets()) {
        if (this.att(s).username === target) {
          this.send(s, { type: 'kicked' });
          try { s.close(); } catch {}
        }
      }
      this.send(ws, { type: 'userBanned', username: target });
      return;
    }

    // ---- 站长设置附件保存位置 / 测试 Telegram（仅站点密码登录）----
    if (msg.type === 'getStorage') {
      if (a.authVia !== 'site') return;
      this.send(ws, { type: 'storageSettings', backend: this.siteSettings.storageBackend, tgTokenSet: !!this.env.TG_BOT_TOKEN, tgChatSet: !!this.env.TG_CHAT_ID });
      return;
    }
    if (msg.type === 'setStorage') {
      if (a.authVia !== 'site') return;
      const backend = msg.backend === 'telegram' ? 'telegram' : 'do';
      this.siteSettings.storageBackend = backend;
      await this.persistSiteSettings();
      this.send(ws, { type: 'storageUpdated', backend, tgTokenSet: !!this.env.TG_BOT_TOKEN, tgChatSet: !!this.env.TG_CHAT_ID });
      return;
    }
    if (msg.type === 'testTelegram') {
      if (a.authVia !== 'site') return;
      if (!this.tgConfigured()) { this.send(ws, { type: 'telegramTest', ok: false, error: '未配置 TG_BOT_TOKEN / TG_CHAT_ID' }); return; }
      try {
        const me = await this.tgApi('/getMe', undefined, 10000);
        this.send(ws, { type: 'telegramTest', ok: true, username: me && me.username ? ('@' + me.username) : '' });
      } catch (e) {
        this.send(ws, { type: 'telegramTest', ok: false, error: String((e && e.message) || e) });
      }
      return;
    }

    // ---- 用户改密码（须登录账号；成功后作废全部旧会话，当场换发新令牌）----
    if (msg.type === 'changePassword') {
      if (a.authVia !== 'account' || !a.username) {
        this.send(ws, { type: 'changePwError', message: '请先登录账号再改密码' });
        return;
      }
      const username = a.username;
      const userKey = 'login:user:' + username;
      const ipKey = 'login:ip:' + (ip || 'unknown');
      const lockMsg = this.checkLock(userKey) || this.checkLock(ipKey);
      if (lockMsg) {
        this.send(ws, { type: 'changePwError', message: lockMsg });
        return;
      }
      const oldPw = String(msg.oldPassword || '');
      const newPw = String(msg.newPassword || '');
      if (newPw.length < MIN_ACCOUNT_PASSWORD || newPw.length > MAX_ACCOUNT_PASSWORD) {
        this.send(ws, { type: 'changePwError', message: `账号密码需 ${MIN_ACCOUNT_PASSWORD}-${MAX_ACCOUNT_PASSWORD} 位` });
        return;
      }
      const acct = this.accounts.get(username);
      if (!acct || (await hashPassword(oldPw, acct.salt)) !== acct.hash) {
        await this.recordFail(userKey);
        await this.recordFail(ipKey);
        this.send(ws, { type: 'changePwError', message: '原密码不对' });
        return;
      }
      await this.clearFail(userKey);
      await this.clearFail(ipKey);
      const salt = randomHex(16);
      const hash = await hashPassword(newPw, salt);
      this.accounts.set(username, { salt, hash, createdAt: acct.createdAt });
      await this.persistAccounts();
      // 作废该账号全部旧会话（其他设备须用新密码重新登录），当场换发一个新令牌
      for (const [h, s] of [...this.sessions.entries()]) {
        if (s.username === username) this.sessions.delete(h);
      }
      await this.persistSessions();
      const token = await this.issueSession(username, 'account');
      this.send(ws, { type: 'passwordChanged', sessionToken: token });
      return;
    }

    // ---- 站长重置用户密码为默认 123456（须站长身份）----
    if (msg.type === 'resetPassword') {
      if (a.authVia !== 'site') return;
      const target = String(msg.username || '').trim();
      if (!target || !this.accounts.has(target)) {
        this.send(ws, { type: 'passwordResetError', message: '账号不存在' });
        return;
      }
      const acct = this.accounts.get(target);
      const salt = randomHex(16);
      const hash = await hashPassword(DEFAULT_RESET_PASSWORD, salt);
      this.accounts.set(target, { salt, hash, createdAt: acct.createdAt });
      await this.persistAccounts();
      // 作废该账号全部会话；并清除登录失败锁定（含 IP 锁定），否则重置后仍登不上
      for (const [h, s] of [...this.sessions.entries()]) {
        if (s.username === target) this.sessions.delete(h);
      }
      await this.persistSessions();
      this.attempts.delete('login:user:' + target);
      for (const [k, v] of [...this.attempts.entries()]) {
        if (k.startsWith('login:ip:') && (v.lockedUntil || 0) > Date.now()) this.attempts.delete(k);
      }
      await this.persistAttempts();
      // 踢掉该账号在线连接，提示其用新密码重新登录
      for (const s of this.ctx.getWebSockets()) {
        if (this.att(s).username === target) {
          this.send(s, { type: 'passwordReset' });
          try { s.close(); } catch {}
        }
      }
      this.send(ws, { type: 'passwordResetOk', username: target });
      return;
    }

    // ---- 申请建房（须站长审核）----
    if (msg.type === 'requestRoom') {
      if (a.authVia !== 'account' && a.authVia !== 'site') {
        this.send(ws, { type: 'error', message: '请先登录账号再申请建房' });
        return;
      }
      const roomName = String(msg.room || '').trim().slice(0, MAX_ROOM);
      const password = String(msg.password || '').trim().slice(0, MAX_PASSWORD);
      if (!roomName) {
        this.send(ws, { type: 'error', message: '房间名不能为空' });
        return;
      }
      if (this.rooms.has(roomName)) {
        this.send(ws, { type: 'error', message: '房间已存在，直接进入即可' });
        return;
      }
      if (this.pendingRooms.some((p) => p.room === roomName)) {
        this.send(ws, { type: 'error', message: '该房间已有待审核申请，请等站长审核' });
        return;
      }
      if (this.pendingRooms.length >= MAX_PENDING_ROOMS) {
        this.send(ws, { type: 'error', message: '待审核申请太多，请稍后再试' });
        return;
      }
      if (this.pendingRooms.filter((p) => p.requester === a.username).length >= MAX_PENDING_PER_USER) {
        this.send(ws, { type: 'error', message: '你已有 3 个待审核申请，等站长处理后再申请' });
        return;
      }
      const rec = { id: randomHex(8), room: roomName, pwSalt: null, pwHash: null, encSalt: randomHex(16), requester: a.username || a.name || '访客', createdAt: Date.now() };
      if (password) {
        rec.pwSalt = randomHex(16);
        rec.pwHash = await hashPassword(password, rec.pwSalt);
      }
      this.pendingRooms.push(rec);
      await this.persistPending();
      this.send(ws, { type: 'roomRequested', id: rec.id, room: roomName });
      this.sendPendingToAdmins();
      return;
    }

    // ---- 站长查看待审核 ----
    if (msg.type === 'getPending') {
      if (a.authVia !== 'site') return;
      this.send(ws, { type: 'pendingRooms', list: this.pendingRooms.map((p) => ({ id: p.id, room: p.room, requester: p.requester, createdAt: p.createdAt })) });
      return;
    }

    // ---- 站长批准建房 ----
    if (msg.type === 'approveRoom') {
      if (a.authVia !== 'site') return;
      const idx = this.pendingRooms.findIndex((p) => p.id === String(msg.id || ''));
      if (idx < 0) { this.send(ws, { type: 'error', message: '申请不存在，可能已处理' }); return; }
      const rec = this.pendingRooms[idx];
      if (this.rooms.has(rec.room)) {
        this.pendingRooms.splice(idx, 1);
        await this.persistPending();
        this.send(ws, { type: 'error', message: '房间已存在，该申请已作废' });
        return;
      }
      if (this.rooms.size >= MAX_ROOMS) {
        this.send(ws, { type: 'error', message: '房间数已满（100 个），先删掉不用的房间' });
        return;
      }
      const room = {
        pwSalt: rec.pwSalt, pwHash: rec.pwHash,
        encrypted: !!rec.pwHash,
        encSalt: rec.encSalt,
        ownerName: rec.requester,
        ownerToken: randomHex(16),
        members: [],
        history: [],
        settings: defaultSettings(),
        admins: [],
        inviteBanned: [],
        banned: [],
        pinned: null,
        announcements: [],
        lastActive: Date.now(),
      };
      this.rooms.set(rec.room, room);
      this.pendingRooms.splice(idx, 1);
      await this.persistAll(rec.room);
      await this.persistPending();
      this.send(ws, { type: 'roomApproved', id: rec.id, room: rec.room });
      // 通知申请人（在线时）
      for (const s of this.ctx.getWebSockets()) {
        if (this.att(s).username === rec.requester) {
          this.send(s, { type: 'roomApproved', id: rec.id, room: rec.room });
        }
      }
      this.sendPendingToAdmins();
      return;
    }

    // ---- 站长驳回建房 ----
    if (msg.type === 'rejectRoom') {
      if (a.authVia !== 'site') return;
      const idx = this.pendingRooms.findIndex((p) => p.id === String(msg.id || ''));
      if (idx < 0) return;
      const rec = this.pendingRooms[idx];
      this.pendingRooms.splice(idx, 1);
      await this.persistPending();
      this.send(ws, { type: 'roomRejected', id: rec.id, room: rec.room });
      for (const s of this.ctx.getWebSockets()) {
        if (this.att(s).username === rec.requester) {
          this.send(s, { type: 'roomRejected', id: rec.id, room: rec.room });
        }
      }
      this.sendPendingToAdmins();
      return;
    }

    // ---- 进房（不再自动建房；必须先有账号身份；房间密码加盐校验 + 限流）----
    if (msg.type === 'join') {
      if (a.room && a.room === String(msg.room || '').trim().slice(0, MAX_ROOM)) return; // 已在该房间，不重复处理
      if (!a.authed || (a.authVia !== 'account' && a.authVia !== 'site' && a.authVia !== 'invite')) {
        this.send(ws, { type: 'error', message: '请先登录账号' });
        return;
      }
      const roomName = String(msg.room || '').trim().slice(0, MAX_ROOM);
      const password = String(msg.password || '').trim().slice(0, MAX_PASSWORD);
      // 账号用户的昵称固定为账号名，防冒充；站长可用输入的昵称
      const name = (a.authVia === 'account' || a.authVia === 'invite') && a.username
        ? a.username
        : (String(msg.name || '').trim().slice(0, MAX_NAME) || a.username || '站长');
      if (!roomName) {
        this.send(ws, { type: 'error', message: '房间名不能为空' });
        return;
      }
      const room = this.rooms.get(roomName);
      if (!room) {
        this.send(ws, { type: 'error', message: '房间不存在或正在等待站长审核，可提交建房申请' });
        return;
      }
      // 邀请登录只能进邀请指定的房间
      if (a.authVia === 'invite' && a.inviteRoom && a.inviteRoom !== roomName) {
        this.send(ws, { type: 'error', message: '邀请链接只能进房间「' + a.inviteRoom + '」' });
        return;
      }
      let isOwner = false;
      // 房主身份：账号名（建房申请人）或浏览器保存的房主令牌（先算出来，隐藏校验要用）
      isOwner = !!msg.ownerToken && msg.ownerToken === room.ownerToken;
      if (!isOwner && room.ownerName && a.username && room.ownerName === a.username) isOwner = true;
      // 隐藏房间：只有站长、房主、管理员、已加入的成员或凭邀请链接能进（其他人连密码提示都不给）
      if (room.settings.hidden) {
        const allowed = a.authVia === 'site' || isOwner || room.admins.includes(name) || (a.username && (room.members || []).includes(a.username)) || (a.authVia === 'invite' && a.inviteRoom === roomName);
        if (!allowed) {
          this.send(ws, { type: 'error', message: '该房间已隐藏，需要站长或房间管理员邀请才能进入' });
          return;
        }
      }
      if (this.roomHasPassword(room)) {
        const rpKey = 'roompw:' + roomName + ':' + (ip || 'unknown');
        const lockMsg = this.checkLock(rpKey);
        if (lockMsg) {
          this.send(ws, { type: 'error', message: '房间密码' + lockMsg.replace('失败次数过多，已锁定，', '试错太多，已锁定，') });
          return;
        }
        if (!(await this.checkRoomPassword(room, password))) {
          await this.recordFail(rpKey);
          this.send(ws, { type: 'error', message: password ? '房间密码不对，请重新输入' : '该房间已加锁，请输入房间密码' });
          return;
        }
        await this.clearFail(rpKey);
      }
      // 房主身份：账号名（建房申请人）或浏览器保存的房主令牌（上面已算过，这里不再重复）
      if (!isOwner && a.authVia !== 'site' && room.banned.includes(name)) {
        this.send(ws, { type: 'error', message: '你已被该房间拉黑' });
        return;
      }
      // 切换房间：校验通过后先离开旧房间（进不去新房不影响旧房）
      if (a.room && a.room !== roomName) {
        const oldRoom = this.rooms.get(a.room);
        if (oldRoom) {
          const oldName = a.room;
          this.setAtt(ws, { room: null });
          oldRoom.lastActive = Date.now();
          await this.persistRoom(oldName);
          this.roomBroadcast(oldName, { type: 'system', text: `${a.name} 离开了聊天室`, count: this.membersOf(oldName).length });
        }
      }
      const isOwnerEff = isOwner || a.authVia === 'site'; // 站长在任何房间都有管理权（但不发房主令牌，令牌只给真正的房主）
      const isAdmin = isOwnerEff || room.admins.includes(name);
      this.setAtt(ws, { name, avatar: cleanAvatar(msg.avatar), room: roomName, isOwner: isOwnerEff, isAdmin });
      const me = this.att(ws);
      // 登记成员：隐藏房间靠它判断“已加入的成员仍可见、可重进”（上限 500 人）
      if (a.username && !(room.members || []).includes(a.username)) {
        room.members = [...(room.members || []), a.username].slice(-500);
      }
      const encrypted = this.roomIsEncrypted(room);
      if (encrypted) this.ensureEncSalt(room);
      // 阅后即焚：进房读到尚未计时的焚毁消息，从现在开始计时；
      // 单条加密消息除外（没解锁等于没读到，等对方解锁时再计时）
      let burnChanged = false;
      for (const e of room.history) {
        if (e.burnTtl && !e.burnAfter && !e.pEnc) {
          e.burnAfter = Date.now() + e.burnTtl * 1000;
          burnChanged = true;
        }
      }
      await this.persistAll(roomName);
      if (burnChanged) await this.armBurnAlarm();
      const welcomeHistory = room.settings.showHistory ? await Promise.all(room.history.map((e) => this.wireEntry(e, !(e.dataLen && e.dataLen > LAZY_DATA)))) : [];
      this.send(ws, {
        type: 'welcome',
        room: roomName,
        count: this.membersOf(roomName).length,
        history: welcomeHistory,
        settings: room.settings,
        isOwner: me.isOwner,
        isAdmin: me.isAdmin,
        canInvite: this.canInviteOf(room, me),
        announcements: room.announcements,
        pinned: room.pinned,
        banned: (me.isOwner || me.isAdmin) ? [...room.banned] : undefined,
        ownerToken: isOwner ? room.ownerToken : undefined,
        // 注意：不再返回 roomPassword（明文已删除）；房间密码由用户自己记住
        encrypted,
        encSalt: encrypted ? room.encSalt : undefined,
        inviteToken: await this.inviteToken(roomName),
        selfId: me.uid,
        username: me.username || '',
        authVia: me.authVia,
        members: this.memberList(roomName, room),
      });
      this.roomBroadcast(roomName, { type: 'system', text: name + ' 进入了聊天室', count: this.membersOf(roomName).length });
      this.sendMembers(roomName, room);
      return;
    }

    if (msg.type === 'rooms') {
      if (!a.authed || (a.authVia !== 'account' && a.authVia !== 'site' && a.authVia !== 'invite')) return;
      await this.sweepExpiredRooms();
      // 房间列表可见范围：公开房间人人可见；隐藏房间只对站长、房主、管理员和已加入的成员可见
      // （成员靠进房时登记的 members；老房间没有该字段时按空处理）
      const siteOwner = a.authVia === 'site';
      const myTokens = new Set(Array.isArray(msg.ownerTokens) ? msg.ownerTokens.slice(0, 100).map(String) : []);
      const isMine = (r) => siteOwner || myTokens.has(r.ownerToken) || (a.username && r.ownerName === a.username) || (r.admins || []).includes(a.username) || (a.username && (r.members || []).includes(a.username));
      const list = [...this.rooms.entries()]
        .filter(([, r]) => !r.settings.hidden || isMine(r))
        .sort(([na, ra], [nb, rb]) => (this.membersOf(nb).length - this.membersOf(na).length) || ((rb.lastActive || 0) - (ra.lastActive || 0)))
        .map(([n, r]) => ({ name: n, count: this.membersOf(n).length, locked: this.roomHasPassword(r), encrypted: this.roomIsEncrypted(r), hidden: !!r.settings.hidden }));
      // 客人本地记录的进过房间：只回还存在的（已删除/过期的前端会清掉不再显示）
      const alive = (Array.isArray(msg.recent) ? msg.recent.slice(0, 20).map(String) : []).filter(n => this.rooms.has(n));
      const resp = { type: 'roomList', rooms: list, siteOwner, alive };
      if (siteOwner) resp.pending = this.pendingRooms.map((p) => ({ id: p.id, room: p.room, requester: p.requester, createdAt: p.createdAt }));
      this.send(ws, resp);
      return;
    }

    if (msg.type === 'resetRoomPassword') {
      // 站长重置任意房间密码（忘了房间密码时用；仅站点密码登录可操作，不需要先进入该房间）
      // 新密码只存加盐哈希，不回显明文；改密码会换加密密钥，旧消息无法解密
      if (a.authVia !== 'site') return;
      const rn = String(msg.room || '').trim().slice(0, MAX_ROOM);
      const target = this.rooms.get(rn);
      if (!target) { this.send(ws, { type: 'error', message: '房间不存在' }); return; }
      const pw = String(msg.password || '').trim().slice(0, MAX_PASSWORD);
      await this.setRoomPasswordHash(target, pw);
      if (pw) target.encSalt = randomHex(16);
      await this.persistRoom(rn);
      this.send(ws, { type: 'roomPasswordReset', room: rn, locked: !!pw });
      this.roomBroadcast(rn, { type: 'system', text: pw ? '站长重置了房间密码' : '站长取消了房间密码（房间已解锁）', count: this.membersOf(rn).length });
      return;
    }

    // ---- 站长房间管理：直接建房、指定管理员、删除成员、删除房间（仅站点密码登录，不需要先进入该房间）----
    if (msg.type === 'adminRooms') {
      if (a.authVia !== 'site') return;
      const list = [...this.rooms.entries()]
        .sort(([na], [nb]) => na.localeCompare(nb, 'zh-CN'))
        .map(([n, r]) => ({
          name: n, ownerName: r.ownerName || '', hidden: !!r.settings.hidden,
          locked: this.roomHasPassword(r), encrypted: this.roomIsEncrypted(r),
          online: this.membersOf(n).length, members: (r.members || []).slice(0, 200),
          admins: [...(r.admins || [])], banned: [...(r.banned || [])],
          lastActive: r.lastActive || 0, historyCount: r.history.length,
        }));
      this.send(ws, { type: 'adminRoomList', rooms: list });
      return;
    }

    if (msg.type === 'adminCreateRoom') {
      if (a.authVia !== 'site') return;
      const roomName = String(msg.room || '').trim().slice(0, MAX_ROOM);
      const password = String(msg.password || '').trim().slice(0, MAX_PASSWORD);
      const owner = String(msg.owner || '').trim().slice(0, 20);
      if (!roomName) { this.send(ws, { type: 'error', message: '房间名不能为空' }); return; }
      if (this.rooms.has(roomName)) { this.send(ws, { type: 'error', message: '房间已存在，直接进入即可' }); return; }
      if (this.rooms.size >= MAX_ROOMS) { this.send(ws, { type: 'error', message: '房间数已满（100 个），先删掉不用的房间' }); return; }
      if (owner && !this.accounts.has(owner)) { this.send(ws, { type: 'error', message: '房主账号不存在，请先让对方注册账号' }); return; }
      const settings = defaultSettings();
      settings.hidden = !!msg.hidden;
      const room = {
        pwSalt: null, pwHash: null,
        encrypted: !!password,
        encSalt: randomHex(16),
        ownerName: owner,
        ownerToken: randomHex(16),
        members: [],
        history: [],
        settings,
        admins: [],
        inviteBanned: [],
        banned: [],
        pinned: null,
        announcements: [],
        lastActive: Date.now(),
      };
      if (password) {
        room.pwSalt = randomHex(16);
        room.pwHash = await hashPassword(password, room.pwSalt);
      }
      this.rooms.set(roomName, room);
      await this.persistAll(roomName);
      this.send(ws, { type: 'roomCreated', room: roomName });
      // 通知指定的房主（在线时），让对方的房间列表刷新
      if (owner) {
        for (const s of this.ctx.getWebSockets()) {
          if (this.att(s).username === owner) this.send(s, { type: 'roomApproved', room: roomName });
        }
      }
      return;
    }

    if (msg.type === 'adminSetRoomAdmin') {
      if (a.authVia !== 'site') return;
      const roomName = String(msg.room || '').trim().slice(0, MAX_ROOM);
      const username = String(msg.username || '').trim();
      const room = this.rooms.get(roomName);
      if (!room) { this.send(ws, { type: 'error', message: '房间不存在' }); return; }
      if (!username || !this.accounts.has(username)) { this.send(ws, { type: 'error', message: '该账号不存在，请先让对方注册账号' }); return; }
      if (msg.admin) {
        if (username === room.ownerName) { this.send(ws, { type: 'error', message: '对方已是房主，无需再设为管理员' }); return; }
        if (!room.admins.includes(username)) room.admins.push(username);
      } else {
        room.admins = room.admins.filter((n) => n !== username);
      }
      await this.persistRoom(roomName);
      for (const s of this.membersOf(roomName)) {
        if (this.att(s).username === username) {
          this.setAtt(s, { isAdmin: !!msg.admin || this.att(s).isOwner });
          this.sendRole(room, s);
        }
      }
      this.sendMembers(roomName, room);
      this.roomBroadcast(roomName, { type: 'system', text: username + (msg.admin ? ' 被站长设为管理员' : ' 被站长取消管理员'), count: this.membersOf(roomName).length });
      this.send(ws, { type: 'roomAdminSet', room: roomName, username, admin: !!msg.admin });
      return;
    }

    if (msg.type === 'adminRemoveMember') {
      if (a.authVia !== 'site') return;
      const roomName = String(msg.room || '').trim().slice(0, MAX_ROOM);
      const username = String(msg.username || '').trim();
      const room = this.rooms.get(roomName);
      if (!room) { this.send(ws, { type: 'error', message: '房间不存在' }); return; }
      if (!username) { this.send(ws, { type: 'error', message: '请输入要删除的成员用户名' }); return; }
      if (username === room.ownerName) { this.send(ws, { type: 'error', message: '不能删除房主，如需处理请删除房间' }); return; }
      room.members = (room.members || []).filter((n) => n !== username);
      room.admins = (room.admins || []).filter((n) => n !== username);
      if (!room.banned.includes(username)) room.banned.push(username);
      for (const s of this.membersOf(roomName)) {
        if (this.att(s).username === username) {
          this.setAtt(s, { kicked: true, room: null, isAdmin: false });
          this.send(s, { type: 'kicked' });
          try { s.close(); } catch {}
        }
      }
      await this.persistRoom(roomName);
      this.roomBroadcast(roomName, { type: 'system', text: username + ' 被站长移出房间并拉黑', count: this.membersOf(roomName).length });
      this.sendMembers(roomName, room);
      this.sendBanned(roomName, room);
      this.send(ws, { type: 'memberRemoved', room: roomName, username });
      return;
    }

    if (msg.type === 'adminUnbanMember') {
      if (a.authVia !== 'site') return;
      const roomName = String(msg.room || '').trim().slice(0, MAX_ROOM);
      const username = String(msg.username || '').trim();
      const room = this.rooms.get(roomName);
      if (!room) { this.send(ws, { type: 'error', message: '房间不存在' }); return; }
      room.banned = (room.banned || []).filter((n) => n !== username);
      await this.persistRoom(roomName);
      this.sendBanned(roomName, room);
      this.send(ws, { type: 'memberUnbanned', room: roomName, username });
      return;
    }

    if (msg.type === 'adminDeleteRoom') {
      if (a.authVia !== 'site') return;
      const roomName = String(msg.room || '').trim().slice(0, MAX_ROOM);
      const room = this.rooms.get(roomName);
      if (!room) { this.send(ws, { type: 'error', message: '房间不存在' }); return; }
      for (const s of this.membersOf(roomName)) {
        this.send(s, { type: 'roomDeleted' });
        this.setAtt(s, { kicked: true });
        try { s.close(); } catch {}
      }
      for (const e of room.history) if (e.dataLen) await this.deleteMedia(e);
      this.rooms.delete(roomName);
      await this.ctx.storage.delete('room:' + roomName);
      await this.persistMeta();
      this.send(ws, { type: 'roomDeletedByAdmin', room: roomName });
      return;
    }

    // ---- 取附件密文（WebSocket）：/media 对加密附件返回 403，前端用此接口取密文再本地解密 ----
    // 校验调用者已登录且当前就在该附件所属房间；条目不存在或无权访问时回 error，不静默丢弃。
    if (msg.type === 'fetchMedia') {
      if (!a.authed) {
        this.send(ws, { type: 'error', message: '请先登录账号' });
        return;
      }
      const msgId = Number(msg.msgId);
      if (!Number.isFinite(msgId)) {
        this.send(ws, { type: 'error', message: '附件不存在' });
        return;
      }
      const curRoom = a.room ? this.rooms.get(a.room) : null;
      if (!curRoom) {
        this.send(ws, { type: 'error', message: '请先进入房间' });
        return;
      }
      const entry = curRoom.history.find((e) => e.id === msgId);
      if (!entry || !entry.dataLen) {
        this.send(ws, { type: 'error', message: '附件不存在或已被删除' });
        return;
      }
      const data = await this.readDataAsync(entry);
      if (!data) {
        this.send(ws, { type: 'error', message: '附件不存在或已被删除' });
        return;
      }
      this.send(ws, { type: 'mediaData', msgId: entry.id, data });
      return;
    }

    if (!a.room) return;
    const roomName = a.room;
    const room = this.rooms.get(roomName);
    if (!room) return;
    const encryptedRoom = this.roomIsEncrypted(room);

    // ---- 撤回：本人消息 5 分钟内可撤回 ----
    // 所有权判断不能只看连接 uid：uid 是每次 WebSocket 连接随机生成的，
    // 重连后就变了，之前发的消息会撤不掉（还静默失败）。账号用户改按
    // 稳定的账号名 senderUser 判断，游客仍按连接 uid + 昵称判断。
    if (msg.type === 'recall') {
      const entry = room.history.find((e) => e.id === msg.msgId);
      if (!entry) return;
      const ownByAccount = !!(entry.senderUser && a.username && entry.senderUser === a.username);
      const ownBySession = entry.senderUid === a.uid && entry.name === a.name;
      if (!ownByAccount && !ownBySession) {
        this.send(ws, { type: 'notice', message: '只能撤回自己的消息' });
        return;
      }
      if (Date.now() - (entry.ts || 0) > RECALL_WINDOW) {
        this.send(ws, { type: 'notice', message: '超过 5 分钟，不能撤回了' });
        return;
      }
      if (entry.dataLen) await this.deleteMedia(entry);
      room.history = room.history.filter((e) => e.id !== msg.msgId);
      await this.persistRoom(roomName);
      this.roomBroadcast(roomName, { type: 'recalled', msgId: msg.msgId });
      return;
    }

    // ---- 阅后即焚（单条加密消息）：对方真正解锁查看时才开始计时 ----
    if (msg.type === 'viewBurn') {
      if (!a.room) return;
      const room = this.rooms.get(a.room);
      if (!room) return;
      const entry = room.history.find((e) => e.id === msg.msgId);
      if (!entry || !entry.burnTtl || entry.burnAfter || !entry.pEnc) return;
      if (entry.senderUid === a.uid) return; // 自己查看不计时，等他人阅读
      entry.burnAfter = Date.now() + entry.burnTtl * 1000;
      await this.persistRoom(a.room);
      await this.armBurnAlarm();
      return;
    }

    if (msg.type === 'msg') {
      const isEnc = encryptedRoom && msg.enc === true && typeof msg.iv === 'string';
      if (encryptedRoom && !isEnc) {
        this.send(ws, { type: 'notice', message: '本房间已加密，请用新版页面发送' });
        return;
      }
      if (!encryptedRoom && msg.enc === true) {
        this.send(ws, { type: 'notice', message: '本房间未加密，消息按明文发送' });
        return;
      }
      // 单条加密消息：text 是消息密码加密后的密文，服务端只存密文 + 盐 + IV，绝不接触密码
      const pEnc = msg.pEnc === true && typeof msg.pSalt === 'string' && typeof msg.pIv === 'string'
        && /^[0-9a-f]{32}$/.test(msg.pSalt) && msg.pIv.length <= 64;
      if (msg.pEnc === true && !pEnc) return;
      const text = String(msg.text || '').trim().slice(0, (isEnc || pEnc) ? MAX_ENC_TEXT : MAX_TEXT);
      if (!text) return;
      if (!a.isOwner) {
        if (!room.settings.allowText) {
          this.send(ws, { type: 'notice', message: '房主已禁止发送文本' });
          return;
        }
        // 加密消息服务端看不到明文，链接禁令无法执行
        if (!isEnc && !room.settings.allowLink && /https?:\/\//i.test(text)) {
          this.send(ws, { type: 'notice', message: '房主已禁止发送链接' });
          return;
        }
      }
      if (this.rateLimited(ws, room)) return;
      const burnTtl = BURN_TTLS.includes(Number(msg.burn)) ? Number(msg.burn) : 0;
      const entry = await this.pushHistory(roomName, room, { type: 'msg', name: a.name || '访客', avatar: a.avatar || '', text, ...(isEnc ? { enc: true, iv: String(msg.iv).slice(0, 64) } : {}), ...(pEnc ? { pEnc: true, pSalt: msg.pSalt, pIv: String(msg.pIv).slice(0, 64) } : {}), time: now(), replyTo: cleanReplyTo(msg), mentions: cleanMentions(msg), senderUid: a.uid, senderUser: a.username || '', ...(burnTtl ? { burnTtl } : {}) }, null);
      this.roomBroadcast(roomName, await this.wireEntry(entry, false));
      // 普通网页链接抓预览卡片（视频链接前端已有播放器，跳过；加密消息不抓）
      const urlMatch = (isEnc || pEnc) ? null : text.match(/https?:\/\/[^\s<]+/);
      if (urlMatch && !/youtube\.com|youtu\.be|bilibili\.com|\.(mp4|webm)(\?|$)/i.test(urlMatch[0])) {
        const cleanUrl = urlMatch[0].replace(/[.,!?;:，。！？；：、）)\]]+$/, '');
        this.fetchPreview(cleanUrl).then(async (preview) => {
          if (preview) {
            entry.preview = preview;
            await this.persistRoom(roomName);
            this.roomBroadcast(roomName, { type: 'preview', msgId: entry.id, preview });
          }
        }).catch(() => {});
      }
      return;
    }

    if (msg.type === 'img' || msg.type === 'sticker') {
      const data = String(msg.data || '');
      const cap = msg.type === 'img' ? MAX_IMG : MAX_STICKER;
      const isEnc = encryptedRoom && msg.enc === true && typeof msg.iv === 'string';
      if (encryptedRoom && !isEnc) {
        this.send(ws, { type: 'notice', message: '本房间已加密，请用新版页面发送' });
        return;
      }
      if (isEnc) {
        // 密文是 base64，按膨胀系数放宽上限；服务端只存密文，不校验图片格式
        if (!/^[A-Za-z0-9+/=]+$/.test(data) || data.length > cap * ENC_OVERHEAD) return;
      } else if (!/^data:image\/(jpeg|png|gif|webp);base64,/.test(data) || data.length > cap) return;
      if (!a.isOwner && !room.settings.allowImage) {
        this.send(ws, { type: 'notice', message: '房主已禁止发送图片' });
        return;
      }
      if (this.rateLimited(ws, room)) return;
      const burnTtl = BURN_TTLS.includes(Number(msg.burn)) ? Number(msg.burn) : 0;
      const entry = await this.pushHistory(roomName, room, { type: msg.type, name: a.name || '访客', avatar: a.avatar || '', time: now(), replyTo: cleanReplyTo(msg), mentions: cleanMentions(msg), senderUid: a.uid, senderUser: a.username || '', ...(isEnc ? { enc: true, iv: String(msg.iv).slice(0, 64) } : {}), ...(burnTtl ? { burnTtl } : {}) }, data);
      const wire = await this.wireEntry(entry, false);
      wire.data = data; delete wire.lazy; // 刚发的附件直接带数据广播（与 Belmo 版一致）
      this.roomBroadcast(roomName, wire);
      return;
    }

    if (msg.type === 'file') {
      const data = String(msg.data || '');
      const isEnc = encryptedRoom && msg.enc === true && typeof msg.iv === 'string';
      if (encryptedRoom && !isEnc) {
        this.send(ws, { type: 'notice', message: '本房间已加密，请用新版页面发送' });
        return;
      }
      let fileName = '';
      let fileNameEnc = null;
      if (isEnc) {
        if (!/^[A-Za-z0-9+/=]+$/.test(data) || data.length > MAX_FILE * ENC_OVERHEAD) return;
        if (!msg.fileNameEnc || typeof msg.fileNameEnc.text !== 'string' || typeof msg.fileNameEnc.iv !== 'string') return;
        fileNameEnc = { text: String(msg.fileNameEnc.text).slice(0, 512), iv: String(msg.fileNameEnc.iv).slice(0, 64) };
      } else {
        if (!data.startsWith('data:') || data.length > MAX_FILE) return;
        fileName = String(msg.fileName || '文件').slice(0, MAX_FILENAME);
      }
      if (!a.isOwner && !room.settings.allowFile) {
        this.send(ws, { type: 'notice', message: '房主已禁止发送文件' });
        return;
      }
      if (this.rateLimited(ws, room)) return;
      const burnTtl = BURN_TTLS.includes(Number(msg.burn)) ? Number(msg.burn) : 0;
      const entry = await this.pushHistory(roomName, room, { type: 'file', name: a.name || '访客', avatar: a.avatar || '', ...(fileName ? { fileName } : {}), ...(fileNameEnc ? { fileNameEnc } : {}), time: now(), replyTo: cleanReplyTo(msg), mentions: cleanMentions(msg), senderUid: a.uid, senderUser: a.username || '', ...(isEnc ? { enc: true, iv: String(msg.iv).slice(0, 64) } : {}), ...(burnTtl ? { burnTtl } : {}) }, data);
      const wire = await this.wireEntry(entry, false);
      wire.data = data; delete wire.lazy;
      this.roomBroadcast(roomName, wire);
      return;
    }

    if (msg.type === 'voice') {
      const data = String(msg.data || '');
      const isEnc = encryptedRoom && msg.enc === true && typeof msg.iv === 'string';
      if (encryptedRoom && !isEnc) {
        this.send(ws, { type: 'notice', message: '本房间已加密，请用新版页面发送' });
        return;
      }
      if (isEnc) {
        if (!/^[A-Za-z0-9+/=]+$/.test(data) || data.length > MAX_VOICE * ENC_OVERHEAD) return;
      } else if (!/^data:audio\/[^;,]+(;[^;,]+)*;base64,/i.test(data) || data.length > MAX_VOICE) return;
      if (!a.isOwner && !room.settings.allowFile) {
        this.send(ws, { type: 'notice', message: '房主已禁止发送文件' });
        return;
      }
      if (this.rateLimited(ws, room)) return;
      const duration = Math.min(120, Math.max(1, Math.round(Number(msg.duration) || 1)));
      const burnTtl = BURN_TTLS.includes(Number(msg.burn)) ? Number(msg.burn) : 0;
      const entry = await this.pushHistory(roomName, room, { type: 'voice', name: a.name || '访客', avatar: a.avatar || '', duration, time: now(), replyTo: cleanReplyTo(msg), mentions: cleanMentions(msg), senderUid: a.uid, senderUser: a.username || '', ...(isEnc ? { enc: true, iv: String(msg.iv).slice(0, 64) } : {}), ...(burnTtl ? { burnTtl } : {}) }, data);
      const wire = await this.wireEntry(entry, false);
      wire.data = data; delete wire.lazy;
      this.roomBroadcast(roomName, wire);
      return;
    }

    if (msg.type === 'edit') {
      const entry = room.history.find((e) => e.id === msg.msgId);
      // 所有权判断与撤回同理：账号用户按稳定的 senderUser，重连后仍可编辑自己的消息
      const ownByAccount = !!(entry && entry.senderUser && a.username && entry.senderUser === a.username);
      const ownBySession = !!(entry && entry.senderUid === a.uid && entry.name === a.name);
      if (!entry || entry.type !== 'msg' || (!ownByAccount && !ownBySession)) return;
      if (Date.now() - (entry.ts || 0) > EDIT_WINDOW) return;
      // 单条加密消息不支持编辑（编辑要重加密，需原密码；直接撤回重发即可）
      if (entry.pEnc) { this.send(ws, { type: 'notice', message: '加密消息不支持编辑，撤回后重发' }); return; }
      const isEnc = encryptedRoom && msg.enc === true && typeof msg.iv === 'string';
      if (encryptedRoom && !isEnc) return;
      const text = String(msg.text || '').trim().slice(0, isEnc ? MAX_ENC_TEXT : MAX_TEXT);
      if (!text) return;
      entry.text = text;
      if (isEnc) { entry.enc = true; entry.iv = String(msg.iv).slice(0, 64); } else { delete entry.enc; delete entry.iv; }
      entry.edited = true;
      await this.persistRoom(roomName);
      this.roomBroadcast(roomName, { type: 'edited', msgId: entry.id, text, ...(isEnc ? { enc: true, iv: entry.iv } : {}) });
      return;
    }

    if (msg.type === 'poll') {
      const isEnc = encryptedRoom && msg.enc === true && typeof msg.iv === 'string'
        && msg.pollEnc && typeof msg.pollEnc.text === 'string' && typeof msg.pollEnc.iv === 'string';
      if (encryptedRoom && !isEnc) {
        this.send(ws, { type: 'notice', message: '本房间已加密，请用新版页面发送' });
        return;
      }
      let question = '';
      let options = [];
      let pollEnc = null;
      let pollOptionCount = 0;
      if (isEnc) {
        pollEnc = { text: String(msg.pollEnc.text).slice(0, MAX_ENC_TEXT), iv: String(msg.pollEnc.iv).slice(0, 64) };
        pollOptionCount = Number(msg.pollOptionCount) || 0;
        if (!Number.isInteger(pollOptionCount) || pollOptionCount < 2 || pollOptionCount > 6) return;
      } else {
        question = String(msg.question || '').trim().slice(0, 100);
        options = (Array.isArray(msg.options) ? msg.options : []).map((o) => String(o || '').trim().slice(0, 50)).filter(Boolean).slice(0, 6);
        if (!question || options.length < 2) return;
      }
      if (this.rateLimited(ws, room)) return;
      const burnTtl = BURN_TTLS.includes(Number(msg.burn)) ? Number(msg.burn) : 0;
      const entry = await this.pushHistory(roomName, room, { type: 'poll', name: a.name || '访客', avatar: a.avatar || '', question, options, ...(pollEnc ? { pollEnc, pollOptionCount } : {}), votes: {}, time: now(), senderUid: a.uid, senderUser: a.username || '', ...(isEnc ? { enc: true, iv: String(msg.iv).slice(0, 64) } : {}), ...(burnTtl ? { burnTtl } : {}) }, null);
      this.roomBroadcast(roomName, await this.wireEntry(entry, false));
      return;
    }

    if (msg.type === 'vote') {
      const entry = room.history.find((e) => e.id === msg.msgId);
      if (!entry || entry.type !== 'poll') return;
      const opt = Number(msg.option);
      const maxOpt = entry.pollOptionCount || (entry.options ? entry.options.length : 0);
      if (!Number.isInteger(opt) || opt < 0 || opt >= maxOpt) return;
      entry.votes = entry.votes || {};
      for (const k of Object.keys(entry.votes)) {
        entry.votes[k] = entry.votes[k].filter((n) => n !== a.name);
        if (!entry.votes[k].length) delete entry.votes[k];
      }
      entry.votes[opt] = entry.votes[opt] || [];
      entry.votes[opt].push(a.name);
      await this.persistRoom(roomName);
      this.roomBroadcast(roomName, { type: 'pollUpdate', msgId: entry.id, votes: entry.votes });
      return;
    }

    if (msg.type === 'fetchData') {
      const entry = room.history.find((e) => e.id === msg.msgId);
      if (!entry || !entry.dataLen) return;
      const data = await this.readDataAsync(entry);
      if (data) this.send(ws, { type: 'data', msgId: entry.id, data });
      return;
    }

    if (msg.type === 'typing') {
      this.roomBroadcast(roomName, { type: 'typing', name: a.name || '访客' });
      return;
    }

    if (msg.type === 'react') {
      const emoji = String(msg.emoji || '').slice(0, 8);
      if (!emoji) return;
      const entry = room.history.find((e) => e.id === msg.msgId);
      if (!entry) return;
      entry.reactions = entry.reactions || {};
      const list = entry.reactions[emoji] || [];
      const idx = list.indexOf(a.name);
      if (idx >= 0) list.splice(idx, 1);
      else list.push(a.name);
      if (list.length) entry.reactions[emoji] = list;
      else delete entry.reactions[emoji];
      await this.persistRoom(roomName);
      this.roomBroadcast(roomName, { type: 'reaction', msgId: entry.id, reactions: entry.reactions });
      return;
    }

    // 以下为管理操作：房主和管理员可做（管理员不能动房主和其他管理员）
    if (!a.isOwner && !a.isAdmin) return;

    const findTarget = (targetId) => {
      for (const s of this.membersOf(roomName)) {
        const ta = this.att(s);
        if (ta.uid === targetId && s !== ws) return { sock: s, att: ta };
      }
      return null;
    };

    if (msg.type === 'kick') {
      const t = findTarget(msg.targetId);
      if (!t) return;
      if (!a.isOwner && (t.att.isOwner || t.att.isAdmin)) return;
      this.setAtt(t.sock, { kicked: true, room: null });
      this.send(t.sock, { type: 'kicked' });
      try { t.sock.close(); } catch {}
      this.roomBroadcast(roomName, { type: 'system', text: (t.att.name || '访客') + ' 被移出房间', count: this.membersOf(roomName).length });
      this.sendMembers(roomName, room);
      return;
    }

    if (msg.type === 'delete') {
      const victim = room.history.find((e) => e.id === msg.msgId);
      if (victim && victim.dataLen) await this.deleteMedia(victim);
      room.history = room.history.filter((e) => e.id !== msg.msgId);
      await this.persistRoom(roomName);
      this.roomBroadcast(roomName, { type: 'deleted', msgId: msg.msgId });
      return;
    }

    if (msg.type === 'ban') {
      const t = findTarget(msg.targetId);
      if (!t) return;
      if (!a.isOwner && (t.att.isOwner || t.att.isAdmin)) return;
      if (t.att.isOwner) return;
      if (!room.banned.includes(t.att.name)) room.banned.push(t.att.name);
      this.setAtt(t.sock, { kicked: true, room: null });
      this.send(t.sock, { type: 'kicked' });
      try { t.sock.close(); } catch {}
      await this.persistRoom(roomName);
      this.roomBroadcast(roomName, { type: 'system', text: (t.att.name || '访客') + ' 被拉黑移出房间', count: this.membersOf(roomName).length });
      this.sendMembers(roomName, room);
      this.sendBanned(roomName, room);
      return;
    }

    if (msg.type === 'unban') {
      room.banned = room.banned.filter((n) => n !== String(msg.name || ''));
      await this.persistRoom(roomName);
      this.sendBanned(roomName, room);
      return;
    }

    if (msg.type === 'pin') {
      const entry = room.history.find((e) => e.id === msg.msgId);
      if (!entry) return;
      room.pinned = { id: entry.id, name: entry.name, text: summaryOf(entry), time: entry.time };
      await this.persistRoom(roomName);
      this.roomBroadcast(roomName, { type: 'pinned', pinned: room.pinned });
      return;
    }

    if (msg.type === 'unpin') {
      room.pinned = null;
      await this.persistRoom(roomName);
      this.roomBroadcast(roomName, { type: 'pinned', pinned: null });
      return;
    }

    if (msg.type === 'announce') {
      const isEnc = encryptedRoom && msg.enc === true && typeof msg.iv === 'string';
      if (encryptedRoom && !isEnc) {
        this.send(ws, { type: 'notice', message: '本房间已加密，请用新版页面发送' });
        return;
      }
      const text = String(msg.text || '').trim().slice(0, isEnc ? MAX_ENC_TEXT : MAX_ANNOUNCE);
      if (!text) return;
      const entry = { id: ++this.msgSeq, text, by: a.name || '访客', time: now(), ...(isEnc ? { enc: true, iv: String(msg.iv).slice(0, 64) } : {}) };
      room.announcements.push(entry);
      if (room.announcements.length > MAX_ANNOUNCEMENTS) room.announcements.shift();
      await this.persistAll(roomName);
      this.roomBroadcast(roomName, { type: 'announcement', announcement: entry });
      return;
    }

    if (msg.type === 'setInviteBan') {
      const t = findTarget(msg.targetId);
      if (!t) return;
      if (!a.isOwner && (t.att.isOwner || t.att.isAdmin)) return;
      if (t.att.isOwner) return;
      if (msg.banned) { if (!room.inviteBanned.includes(t.att.name)) room.inviteBanned.push(t.att.name); }
      else room.inviteBanned = room.inviteBanned.filter((n) => n !== t.att.name);
      await this.persistRoom(roomName);
      this.sendRole(room, t.sock);
      this.sendMembers(roomName, room);
      return;
    }

    // 以下为房主专属操作
    if (!a.isOwner) return;

    if (msg.type === 'setAdmin') {
      const t = findTarget(msg.targetId);
      if (!t || t.att.isOwner) return;
      if (msg.admin) { if (!room.admins.includes(t.att.name)) room.admins.push(t.att.name); this.setAtt(t.sock, { isAdmin: true }); }
      else { room.admins = room.admins.filter((n) => n !== t.att.name); this.setAtt(t.sock, { isAdmin: false }); }
      await this.persistRoom(roomName);
      this.sendRole(room, t.sock);
      this.sendMembers(roomName, room);
      this.roomBroadcast(roomName, { type: 'system', text: (t.att.name || '访客') + (msg.admin ? ' 被设为管理员' : ' 被取消管理员'), count: this.membersOf(roomName).length });
      return;
    }

    if (msg.type === 'deleteRoom') {
      const deletedName = roomName;
      // 其他成员：通知后断开；删除者本人保持连接，由前端自动跳到下一个房间
      for (const s of this.membersOf(deletedName)) {
        if (s === ws) continue;
        this.send(s, { type: 'roomDeleted' });
        this.setAtt(s, { kicked: true });
        try { s.close(); } catch {}
      }
      for (const e of room.history) if (e.dataLen) await this.deleteMedia(e);
      this.setAtt(ws, { room: null, isOwner: false, isAdmin: false });
      this.rooms.delete(deletedName);
      await this.ctx.storage.delete('room:' + deletedName);
      await this.persistMeta();
      this.send(ws, { type: 'roomDeletedByMe', room: deletedName });
      return;
    }

    if (msg.type === 'setRoomPassword') {
      const pw = String(msg.password || '').trim().slice(0, MAX_PASSWORD);
      await this.setRoomPasswordHash(room, pw);
      // 改密码 = 换加密密钥：旧消息将无法解密；新 salt 发给前端重新派生密钥
      if (pw) room.encSalt = randomHex(16);
      await this.persistRoom(roomName);
      this.send(ws, { type: 'roomPassword', encSalt: room.encSalt || '' });
      this.roomBroadcast(roomName, { type: 'system', text: pw ? '房主修改了房间密码' : '房主取消了房间密码（房间已解锁）', count: this.membersOf(roomName).length });
      return;
    }

    if (msg.type === 'settings') {
      const s = msg.settings || {};
      for (const k of ['showHistory', 'allowText', 'allowImage', 'allowLink', 'allowFile', 'hidden']) {
        if (k in s) room.settings[k] = !!s[k];
      }
      if (s.inviteMode === 'all' || s.inviteMode === 'admins') room.settings.inviteMode = s.inviteMode;
      if (typeof s.desc === 'string') room.settings.desc = s.desc.trim().slice(0, MAX_DESC);
      if ([0, 3, 5, 10, 30].includes(Number(s.slowMode))) room.settings.slowMode = Number(s.slowMode);
      const kd = Number(s.keepDays);
      if (kd >= 1 && kd <= 3650) room.settings.keepDays = Math.floor(kd);
      await this.persistRoom(roomName);
      this.roomBroadcast(roomName, { type: 'settings', settings: room.settings });
      for (const s2 of this.membersOf(roomName)) this.sendRole(room, s2);
      this.roomBroadcast(roomName, { type: 'system', text: '房主更新了房间设置', count: this.membersOf(roomName).length });
      return;
    }
  }

  async webSocketClose(ws) {
    const a = this.att(ws);
    if (!a.room || a.kicked) return;
    const room = this.rooms.get(a.room);
    if (!room) return;
    room.lastActive = Date.now();
    await this.persistRoom(a.room);
    const remaining = this.membersOf(a.room).filter((s) => s !== ws);
    if (remaining.length > 0) {
      const data = JSON.stringify({ type: 'system', text: (a.name || '访客') + ' 离开了聊天室', count: remaining.length });
      for (const s of remaining) { try { s.send(data); } catch {} }
      // 成员名单也只发给还在的人
      const list = remaining.map((s) => {
        const x = this.att(s);
        return { id: x.uid, name: x.name, avatar: x.avatar || '', owner: !!x.isOwner, admin: !!x.isAdmin, canInvite: this.canInviteOf(room, x) };
      });
      const mdata = JSON.stringify({ type: 'members', list, count: remaining.length });
      for (const s of remaining) { try { s.send(mdata); } catch {} }
    }
    // 人走光也保留房间（名字/密码/设置/历史都在存储里），方便下次直接进
  }

  async webSocketError(ws) {
    try { ws.close(); } catch {}
  }
}
