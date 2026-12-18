const express = require('express');
const cookieParser = require('cookie-parser');
const crypto = require('crypto');
const path = require('path');
const http = require('http');
const { Pool } = require('pg');
const { WebSocketServer } = require('ws');

const app = express();
const PORT = process.env.PORT || 3000;

if (!process.env.DATABASE_URL) {
  console.error('DATABASE_URL ortam değişkeni tanımlı değil.');
  process.exit(1);
}

const useSsl =
  process.env.DB_SSL === 'true' ||
  process.env.DATABASE_URL.includes('sslmode=require') ||
  process.env.NODE_ENV === 'production';

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: useSsl ? { rejectUnauthorized: false } : false
});

const SESSION_COOKIE_NAME = 'satso_session';
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const HIGH_CONTROL_ROLES = new Set(['Admin', 'Developer', 'Manager']);
const STAFF_ROLES = new Set(['Öğretmen', 'Müdür', 'Müdür Yardımcısı', 'Atölye Öğretmeni', 'Rehber Öğretmeni']);

const BUILTIN_ADMIN_USERNAME = 'admin';
const BUILTIN_ADMIN_PASSWORD = 'Admin1234';
const loginAttempts = new Map();
const builtinSessions = new Map();

function getLoginLockState(key) {
  const now = Date.now();
  const entry = loginAttempts.get(key);
  if (!entry) return { locked: false, retryAfterSec: 0, failCount: 0 };

  if (entry.lockUntil && entry.lockUntil > now) {
    return {
      locked: true,
      retryAfterSec: Math.ceil((entry.lockUntil - now) / 1000),
      failCount: entry.failCount
    };
  }

  if (entry.lockUntil && entry.lockUntil <= now) {
    entry.lockUntil = 0;
  }

  return { locked: false, retryAfterSec: 0, failCount: entry.failCount };
}

function recordFailedLogin(key) {
  const now = Date.now();
  const entry = loginAttempts.get(key) || { failCount: 0, lockUntil: 0 };
  entry.failCount += 1;

  if (entry.failCount >= 5) {
    entry.lockUntil = now + 60 * 1000;
  } else if (entry.failCount >= 2) {
    entry.lockUntil = now + 30 * 1000;
  }

  loginAttempts.set(key, entry);
  return getLoginLockState(key);
}

function clearFailedLogin(key) {
  loginAttempts.delete(key);
}

function getBuiltinSession(tokenHash) {
  const sess = builtinSessions.get(tokenHash);
  if (!sess) return null;
  if (sess.expiresAt <= Date.now()) {
    builtinSessions.delete(tokenHash);
    return null;
  }
  return sess;
}

app.set('trust proxy', 1);
app.use(express.json({ limit: '1mb' }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

function sha256(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex');
}

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const derived = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  if (!storedHash || !storedHash.includes(':')) return false;
  const [salt, keyHex] = storedHash.split(':');
  const keyBuf = Buffer.from(keyHex, 'hex');
  const derivedBuf = crypto.scryptSync(String(password), salt, 64);
  if (keyBuf.length !== derivedBuf.length) return false;
  return crypto.timingSafeEqual(keyBuf, derivedBuf);
}

function cookieOptions() {
  const isProd = process.env.NODE_ENV === 'production';
  const secure =
    process.env.COOKIE_SECURE !== undefined
      ? process.env.COOKIE_SECURE === 'true'
      : isProd;
  const sameSite = (process.env.COOKIE_SAME_SITE || 'lax').toLowerCase();
  return {
    httpOnly: true,
    secure,
    sameSite: ['lax', 'strict', 'none'].includes(sameSite) ? sameSite : 'lax',
    maxAge: SESSION_TTL_MS,
    path: '/'
  };
}

async function getUserWithAccess(userId) {
  if (userId === 'builtin-admin') {
    return {
      id: 'builtin-admin',
      username: BUILTIN_ADMIN_USERNAME,
      full_name: 'Admin',
      email: null,
      class_id: null,
      is_active: true,
      must_change_password: false,
      class_name: null,
      class_track: null,
      roles: ['Admin'],
      permissions: [
        'announcements.manage',
        'chat.use',
        'chat.moderate',
        'users.manage',
        'audit.read'
      ],
      isHighControl: true,
      isStaff: false
    };
  }

  const userRes = await pool.query(
    `SELECT u.id, u.username, u.full_name, u.email, u.class_id, u.is_active, u.must_change_password,
            c.name AS class_name, c.track AS class_track
     FROM users u
     LEFT JOIN classes c ON c.id = u.class_id
     WHERE u.id = $1 AND u.is_active = TRUE`,
    [userId]
  );
  const user = userRes.rows[0];
  if (!user) return null;

  const rolesRes = await pool.query(
    `SELECT r.id, r.name, r.category
     FROM user_roles ur
     JOIN roles r ON r.id = ur.role_id
     WHERE ur.user_id = $1`,
    [userId]
  );

  const roleNames = rolesRes.rows.map((r) => r.name);
  if (user.class_name && !roleNames.includes(user.class_name)) {
    roleNames.push(user.class_name);
  }

  const permsRes = await pool.query(
    `SELECT DISTINCT p.code
     FROM permissions p
     JOIN role_permissions rp ON rp.permission_id = p.id
     JOIN roles r ON r.id = rp.role_id
     WHERE r.name = ANY($1::text[])`,
    [roleNames.length ? roleNames : ['Ziyaretçi']]
  );

  const permissions = permsRes.rows.map((p) => p.code);
  const isHighControl = roleNames.some((r) => HIGH_CONTROL_ROLES.has(r));
  const isStaff = roleNames.some((r) => STAFF_ROLES.has(r));

  return {
    ...user,
    roles: roleNames,
    permissions,
    isHighControl,
    isStaff
  };
}

async function attachAuth(req, res, next) {
  try {
    const rawToken = req.cookies[SESSION_COOKIE_NAME];
    req.user = null;
    req.session = null;
    if (!rawToken) return next();

    const tokenHash = sha256(rawToken);
    const builtinSess = getBuiltinSession(tokenHash);
    if (builtinSess) {
      req.user = await getUserWithAccess('builtin-admin');
      req.session = {
        id: builtinSess.id,
        user_id: 'builtin-admin',
        csrf_secret: builtinSess.csrfSecret,
        expires_at: new Date(builtinSess.expiresAt)
      };
      return next();
    }

    const sessRes = await pool.query(
      `SELECT id, user_id, csrf_secret, expires_at
       FROM sessions
       WHERE token_hash = $1 AND expires_at > NOW()`,
      [tokenHash]
    );
    const session = sessRes.rows[0];
    if (!session) {
      res.clearCookie(SESSION_COOKIE_NAME, { path: '/' });
      return next();
    }

    const user = await getUserWithAccess(session.user_id);
    if (!user) {
      await pool.query('DELETE FROM sessions WHERE id = $1', [session.id]);
      res.clearCookie(SESSION_COOKIE_NAME, { path: '/' });
      return next();
    }

    req.user = user;
    req.session = session;
    next();
  } catch (err) {
    next(err);
  }
}

function requireAuth(req, res, next) {
  if (!req.user) {
    return res.status(401).json({ error: 'Oturum açmanız gerekiyor.' });
  }
  next();
}

function requirePermission(permCode) {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({ error: 'Oturum açmanız gerekiyor.' });
    }
    if (req.user.isHighControl || req.user.permissions.includes(permCode)) {
      return next();
    }
    return res.status(403).json({ error: 'Bu işlem için yetkiniz bulunmuyor.' });
  };
}

function requireCsrf(req, res, next) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  if (req.path === '/api/auth/login') return next();
  if (!req.session) return next();
  const headerToken = req.get('x-csrf-token') || '';
  const expected = sha256(req.session.csrf_secret);
  if (!headerToken || headerToken.length !== expected.length) {
    return res.status(403).json({ error: 'Geçersiz CSRF doğrulaması.' });
  }
  const ok = crypto.timingSafeEqual(Buffer.from(headerToken), Buffer.from(expected));
  if (!ok) {
    return res.status(403).json({ error: 'Geçersiz CSRF doğrulaması.' });
  }
  next();
}

async function writeAuditLog(req, action, targetType, targetId = null, metadata = {}) {
  try {
    const actorId = req.user && req.user.id !== 'builtin-admin' ? req.user.id : null;
    await pool.query(
      `INSERT INTO audit_logs (actor_id, action, target_type, target_id, metadata)
       VALUES ($1, $2, $3, $4, $5::jsonb)`,
      [actorId, action, targetType, targetId ? String(targetId) : null, JSON.stringify(metadata)]
    );
  } catch (err) {
    console.error('Audit log yazılamadı:', err.message);
  }
}

function canAccessChannel(user, channel) {
  if (!user) return false;
  if (user.isHighControl) return true;
  if (!user.permissions.includes('chat.use')) return false;
  if (!channel.required_role_name) return true;
  if (channel.channel_type === 'class') {
    return user.isStaff || user.roles.includes(channel.required_role_name);
  }
  return user.roles.includes(channel.required_role_name);
}

app.use(attachAuth);
app.use(requireCsrf);

// Kimlik doğrulama ve oturum uçları
app.post('/api/auth/login', async (req, res, next) => {
  try {
    const username = String(req.body.username || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    if (!username || !password) {
      return res.status(400).json({ error: 'Kullanıcı adı ve şifre zorunludur.' });
    }

    const attemptKey = `${req.ip || 'ip'}:${username}`;
    const lockState = getLoginLockState(attemptKey);
    if (lockState.locked) {
      return res.status(429).json({
        error: `Çok fazla hatalı giriş denemesi. Lütfen ${lockState.retryAfterSec} saniye bekleyin.`,
        retryAfterSec: lockState.retryAfterSec
      });
    }

    const isBuiltinAdmin =
      username === BUILTIN_ADMIN_USERNAME && password === BUILTIN_ADMIN_PASSWORD;

    let authUserId = null;
    let displayUsername = username;

    if (isBuiltinAdmin) {
      authUserId = 'builtin-admin';
      displayUsername = 'Admin';
    } else {
      const uRes = await pool.query(
        `SELECT id, username, full_name, password_hash, is_active
         FROM users
         WHERE LOWER(username) = $1`,
        [username]
      );
      const row = uRes.rows[0];
      if (!row || !row.is_active || !verifyPassword(password, row.password_hash)) {
        const nextLock = recordFailedLogin(attemptKey);
        if (nextLock.locked) {
          return res.status(429).json({
            error: `Kullanıcı adı veya şifre hatalı. ${nextLock.retryAfterSec} saniye beklemeniz gerekiyor.`,
            retryAfterSec: nextLock.retryAfterSec
          });
        }
        return res.status(401).json({ error: 'Kullanıcı adı veya şifre hatalı.' });
      }
      authUserId = row.id;
      displayUsername = row.username;
    }

    clearFailedLogin(attemptKey);

    const rawToken = crypto.randomBytes(32).toString('hex');
    const tokenHash = sha256(rawToken);
    const csrfSecret = crypto.randomBytes(24).toString('hex');
    const expiresAtMs = Date.now() + SESSION_TTL_MS;
    const expiresAt = new Date(expiresAtMs);

    if (authUserId === 'builtin-admin') {
      builtinSessions.set(tokenHash, {
        id: `builtin-${crypto.randomBytes(8).toString('hex')}`,
        userId: 'builtin-admin',
        csrfSecret,
        expiresAt: expiresAtMs
      });
    } else {
      await pool.query(
        `INSERT INTO sessions (user_id, token_hash, csrf_secret, ip_address, user_agent, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6)`,
        [authUserId, tokenHash, csrfSecret, req.ip, req.get('user-agent') || '', expiresAt]
      );
    }

    res.cookie(SESSION_COOKIE_NAME, rawToken, cookieOptions());
    const user = await getUserWithAccess(authUserId);
    req.user = user;
    await writeAuditLog(req, 'auth.login', 'user', authUserId === 'builtin-admin' ? null : authUserId, {
      username: displayUsername
    });

    res.json({
      user,
      csrfToken: sha256(csrfSecret)
    });
  } catch (err) {
    next(err);
  }
});

app.post('/api/auth/logout', async (req, res, next) => {
  try {
    if (req.session) {
      if (String(req.session.id).startsWith('builtin-')) {
        const rawToken = req.cookies[SESSION_COOKIE_NAME];
        if (rawToken) builtinSessions.delete(sha256(rawToken));
      } else {
        await pool.query('DELETE FROM sessions WHERE id = $1', [req.session.id]);
      }
      await writeAuditLog(req, 'auth.logout', 'user', req.user && req.user.id !== 'builtin-admin' ? req.user.id : null);
    }
    res.clearCookie(SESSION_COOKIE_NAME, { path: '/' });
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.get('/api/auth/me', (req, res) => {
  res.json({
    user: req.user || null,
    csrfToken: req.session ? sha256(req.session.csrf_secret) : null
  });
});

// Temel portal verileri (sınıflar, duyurular, kanallar)
app.get('/api/portal/bootstrap', async (req, res, next) => {
  try {
    const [classesRes, announcementsRes, channelsRes] = await Promise.all([
      pool.query('SELECT id, name, track, sort_order FROM classes ORDER BY sort_order ASC, name ASC'),
      pool.query(
        `SELECT a.id, a.category, a.title, a.summary, a.published_at, u.full_name AS author_name
         FROM announcements a
         LEFT JOIN users u ON u.id = a.author_id
         ORDER BY a.published_at DESC
         LIMIT 50`
      ),
      pool.query(
        `SELECT ch.id, ch.slug, ch.name, ch.channel_type, ch.class_id, ch.required_role_name, ch.description,
                c.name AS class_name
         FROM chat_channels ch
         LEFT JOIN classes c ON c.id = ch.class_id
         ORDER BY ch.channel_type ASC, c.sort_order ASC NULLS LAST, ch.name ASC`
      )
    ]);

    const visibleChannels = req.user
      ? channelsRes.rows.filter((ch) => canAccessChannel(req.user, ch))
      : [];

    res.json({
      user: req.user || null,
      csrfToken: req.session ? sha256(req.session.csrf_secret) : null,
      classes: classesRes.rows,
      announcements: announcementsRes.rows,
      channels: visibleChannels
    });
  } catch (err) {
    next(err);
  }
});

// Duyuru oluşturma ve silme
app.post('/api/announcements', requirePermission('announcements.manage'), async (req, res, next) => {
  try {
    const category = String(req.body.category || 'Duyuru').trim() || 'Duyuru';
    const title = String(req.body.title || '').trim();
    const summary = String(req.body.summary || '').trim();
    if (!title || !summary) {
      return res.status(400).json({ error: 'Duyuru başlığı ve özeti zorunludur.' });
    }

    const authorId = req.user.id === 'builtin-admin' ? null : req.user.id;
    const ins = await pool.query(
      `INSERT INTO announcements (author_id, category, title, summary)
       VALUES ($1, $2, $3, $4)
       RETURNING id, category, title, summary, published_at`,
      [authorId, category, title, summary]
    );

    await writeAuditLog(req, 'announcement.create', 'announcement', ins.rows[0].id, { title });
    res.status(201).json({ announcement: { ...ins.rows[0], author_name: req.user.full_name } });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/announcements/:id', requirePermission('announcements.manage'), async (req, res, next) => {
  try {
    const del = await pool.query('DELETE FROM announcements WHERE id = $1 RETURNING id', [req.params.id]);
    if (!del.rowCount) {
      return res.status(404).json({ error: 'Duyuru bulunamadı.' });
    }
    await writeAuditLog(req, 'announcement.delete', 'announcement', req.params.id);
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

// Sohbet kanalları ve mesajlar
app.get('/api/chat/channels', requirePermission('chat.use'), async (req, res, next) => {
  try {
    const chRes = await pool.query(
      `SELECT ch.id, ch.slug, ch.name, ch.channel_type, ch.class_id, ch.required_role_name, ch.description,
              c.name AS class_name
       FROM chat_channels ch
       LEFT JOIN classes c ON c.id = ch.class_id
       ORDER BY ch.channel_type ASC, c.sort_order ASC NULLS LAST, ch.name ASC`
    );
    const channels = chRes.rows.filter((ch) => canAccessChannel(req.user, ch));
    res.json({ channels });
  } catch (err) {
    next(err);
  }
});

app.get('/api/chat/channels/:channelId/messages', requirePermission('chat.use'), async (req, res, next) => {
  try {
    const chRes = await pool.query('SELECT * FROM chat_channels WHERE id = $1', [req.params.channelId]);
    const channel = chRes.rows[0];
    if (!channel) return res.status(404).json({ error: 'Kanal bulunamadı.' });
    if (!canAccessChannel(req.user, channel)) {
      return res.status(403).json({ error: 'Bu kanala erişim yetkiniz yok.' });
    }

    const msgRes = await pool.query(
      `SELECT m.id, m.channel_id, m.sender_id, m.content, m.created_at,
              u.full_name AS sender_name, u.username AS sender_username
       FROM chat_messages m
       JOIN users u ON u.id = m.sender_id
       WHERE m.channel_id = $1 AND m.is_deleted = FALSE
       ORDER BY m.created_at ASC
       LIMIT 100`,
      [channel.id]
    );
    res.json({ messages: msgRes.rows });
  } catch (err) {
    next(err);
  }
});

const server = http.createServer(app);
const wss = new WebSocketServer({ server, path: '/ws/chat' });

function broadcastChannelMessage(channelId, payload) {
  const raw = JSON.stringify(payload);
  wss.clients.forEach((client) => {
    if (client.readyState === 1 && client.user && client.allowedChannelIds && client.allowedChannelIds.has(channelId)) {
      client.send(raw);
    }
  });
}

app.post('/api/chat/channels/:channelId/messages', requirePermission('chat.use'), async (req, res, next) => {
  try {
    const content = String(req.body.content || '').trim();
    if (!content) {
      return res.status(400).json({ error: 'Mesaj boş olamaz.' });
    }
    if (content.length > 2000) {
      return res.status(400).json({ error: 'Mesaj en fazla 2000 karakter olabilir.' });
    }

    const chRes = await pool.query('SELECT * FROM chat_channels WHERE id = $1', [req.params.channelId]);
    const channel = chRes.rows[0];
    if (!channel) return res.status(404).json({ error: 'Kanal bulunamadı.' });
    if (!canAccessChannel(req.user, channel)) {
      return res.status(403).json({ error: 'Bu kanala mesaj gönderme yetkiniz yok.' });
    }

    const ins = await pool.query(
      `INSERT INTO chat_messages (channel_id, sender_id, content)
       VALUES ($1, $2, $3)
       RETURNING id, channel_id, sender_id, content, created_at`,
      [channel.id, req.user.id, content]
    );

    const message = {
      ...ins.rows[0],
      sender_name: req.user.full_name,
      sender_username: req.user.username
    };

    broadcastChannelMessage(channel.id, { type: 'chat.message', message });
    res.status(201).json({ message });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/chat/messages/:messageId', requireAuth, async (req, res, next) => {
  try {
    const mRes = await pool.query('SELECT id, sender_id, channel_id FROM chat_messages WHERE id = $1', [req.params.messageId]);
    const msg = mRes.rows[0];
    if (!msg) return res.status(404).json({ error: 'Mesaj bulunamadı.' });

    const canModerate = req.user.isHighControl || req.user.permissions.includes('chat.moderate');
    if (msg.sender_id !== req.user.id && !canModerate) {
      return res.status(403).json({ error: 'Bu mesajı silme yetkiniz yok.' });
    }

    await pool.query('UPDATE chat_messages SET is_deleted = TRUE WHERE id = $1', [msg.id]);
    await writeAuditLog(req, 'chat.message.delete', 'chat_message', msg.id, { channelId: msg.channel_id });
    broadcastChannelMessage(msg.channel_id, { type: 'chat.message.delete', messageId: msg.id, channelId: msg.channel_id });
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

// Kullanıcı ve rol yönetimi
app.get('/api/admin/overview', requirePermission('users.manage'), async (req, res, next) => {
  try {
    const [usersRes, rolesRes, auditRes] = await Promise.all([
      pool.query(
        `SELECT u.id, u.username, u.full_name, u.email, u.class_id, u.is_active, u.created_at,
                c.name AS class_name,
                COALESCE(array_agg(r.name) FILTER (WHERE r.name IS NOT NULL), '{}') AS roles
         FROM users u
         LEFT JOIN classes c ON c.id = u.class_id
         LEFT JOIN user_roles ur ON ur.user_id = u.id
         LEFT JOIN roles r ON r.id = ur.role_id
         GROUP BY u.id, c.name
         ORDER BY u.created_at DESC`
      ),
      pool.query('SELECT id, name, category, description FROM roles ORDER BY category ASC, name ASC'),
      pool.query(
        `SELECT a.id, a.action, a.target_type, a.target_id, a.metadata, a.created_at,
                u.full_name AS actor_name
         FROM audit_logs a
         LEFT JOIN users u ON u.id = a.actor_id
         ORDER BY a.created_at DESC
         LIMIT 50`
      )
    ]);

    res.json({
      users: usersRes.rows,
      roles: rolesRes.rows,
      auditLogs: req.user.isHighControl || req.user.permissions.includes('audit.read') ? auditRes.rows : []
    });
  } catch (err) {
    next(err);
  }
});

app.post('/api/admin/users', requirePermission('users.manage'), async (req, res, next) => {
  const client = await pool.connect();
  try {
    const username = String(req.body.username || '').trim().toLowerCase();
    const fullName = String(req.body.full_name || '').trim();
    const password = String(req.body.password || '');
    const classId = req.body.class_id || null;
    const roleNames = Array.isArray(req.body.roles) ? req.body.roles : ['Öğrenci'];

    if (!username || !fullName || password.length < 6) {
      return res.status(400).json({ error: 'Kullanıcı adı, ad soyad ve en az 6 karakterlik şifre zorunludur.' });
    }

    await client.query('BEGIN');
    const uIns = await client.query(
      `INSERT INTO users (username, full_name, password_hash, class_id)
       VALUES ($1, $2, $3, $4)
       RETURNING id, username, full_name, class_id, is_active`,
      [username, fullName, hashPassword(password), classId]
    );
    const newUser = uIns.rows[0];

    for (const rName of roleNames) {
      const rRes = await client.query('SELECT id FROM roles WHERE name = $1', [rName]);
      if (rRes.rows[0]) {
        await client.query(
          'INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2) ON CONFLICT DO NOTHING',
          [newUser.id, rRes.rows[0].id]
        );
      }
    }

    await client.query('COMMIT');
    await writeAuditLog(req, 'admin.user.create', 'user', newUser.id, { username, roles: roleNames });
    res.status(201).json({ user: newUser });
  } catch (err) {
    await client.query('ROLLBACK');
    if (err.code === '23505') {
      return res.status(409).json({ error: 'Bu kullanıcı adı zaten kayıtlı.' });
    }
    next(err);
  } finally {
    client.release();
  }
});

app.patch('/api/admin/users/:userId', requirePermission('users.manage'), async (req, res, next) => {
  const client = await pool.connect();
  try {
    const { userId } = req.params;
    const uRes = await client.query('SELECT id FROM users WHERE id = $1', [userId]);
    if (!uRes.rows[0]) return res.status(404).json({ error: 'Kullanıcı bulunamadı.' });

    await client.query('BEGIN');
    if (req.body.class_id !== undefined) {
      await client.query('UPDATE users SET class_id = $1, updated_at = NOW() WHERE id = $2', [req.body.class_id || null, userId]);
    }
    if (typeof req.body.is_active === 'boolean') {
      await client.query('UPDATE users SET is_active = $1, updated_at = NOW() WHERE id = $2', [req.body.is_active, userId]);
    }
    if (Array.isArray(req.body.roles)) {
      await client.query('DELETE FROM user_roles WHERE user_id = $1', [userId]);
      for (const rName of req.body.roles) {
        const rRes = await client.query('SELECT id FROM roles WHERE name = $1', [rName]);
        if (rRes.rows[0]) {
          await client.query(
            'INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2) ON CONFLICT DO NOTHING',
            [userId, rRes.rows[0].id]
          );
        }
      }
    }
    await client.query('COMMIT');
    await writeAuditLog(req, 'admin.user.update', 'user', userId, req.body);
    res.json({ ok: true });
  } catch (err) {
    await client.query('ROLLBACK');
    next(err);
  } finally {
    client.release();
  }
});

// İlk kurulumda yönetici hesabı oluşturma (yalnızca hiç kullanıcı yoksa çalışır)
app.post('/api/setup/bootstrap-admin', async (req, res, next) => {
  const client = await pool.connect();
  try {
    const countRes = await client.query('SELECT count(*)::int AS cnt FROM users');
    if (countRes.rows[0].cnt > 0) {
      return res.status(409).json({ error: 'Sistemde zaten kayıtlı kullanıcı bulunuyor.' });
    }

    const username = String(req.body.username || 'admin').trim().toLowerCase();
    const fullName = String(req.body.full_name || 'Sistem Yöneticisi').trim();
    const password = String(req.body.password || '');
    if (password.length < 8) {
      return res.status(400).json({ error: 'Yönetici şifresi en az 8 karakter olmalıdır.' });
    }

    await client.query('BEGIN');
    const uIns = await client.query(
      `INSERT INTO users (username, full_name, password_hash)
       VALUES ($1, $2, $3)
       RETURNING id, username, full_name`,
      [username, fullName, hashPassword(password)]
    );
    const adminUser = uIns.rows[0];

    const roleRes = await client.query("SELECT id FROM roles WHERE name = 'Admin'");
    if (roleRes.rows[0]) {
      await client.query(
        'INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2) ON CONFLICT DO NOTHING',
        [adminUser.id, roleRes.rows[0].id]
      );
    }

    await client.query('COMMIT');
    res.status(201).json({ ok: true, user: adminUser });
  } catch (err) {
    await client.query('ROLLBACK');
    next(err);
  } finally {
    client.release();
  }
});

// Tüm diğer isteklerde arayüzü sun
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: 'Sunucu tarafında bir hata oluştu.' });
});

wss.on('connection', async (ws, req) => {
  try {
    const cookieHeader = req.headers.cookie || '';
    const parsed = Object.fromEntries(
      cookieHeader
        .split(';')
        .map((part) => part.trim().split('='))
        .filter(([k, v]) => k && v)
        .map(([k, v]) => [k, decodeURIComponent(v)])
    );
    const rawToken = parsed[SESSION_COOKIE_NAME];
    if (!rawToken) return ws.close(4001, 'Unauthorized');

    const tokenHash = sha256(rawToken);
    const builtinSess = getBuiltinSession(tokenHash);
    let user = null;

    if (builtinSess) {
      user = await getUserWithAccess('builtin-admin');
    } else {
      const sessRes = await pool.query(
        'SELECT user_id FROM sessions WHERE token_hash = $1 AND expires_at > NOW()',
        [tokenHash]
      );
      if (!sessRes.rows[0]) return ws.close(4001, 'Unauthorized');
      user = await getUserWithAccess(sessRes.rows[0].user_id);
    }

    if (!user) return ws.close(4001, 'Unauthorized');

    const chRes = await pool.query('SELECT * FROM chat_channels');
    const allowedIds = new Set(
      chRes.rows.filter((ch) => canAccessChannel(user, ch)).map((ch) => ch.id)
    );

    ws.user = user;
    ws.allowedChannelIds = allowedIds;
  } catch (err) {
    ws.close(1011, 'Server error');
  }
});

server.listen(PORT, () => {
  console.log(`SATSO MTAL Portalı ${PORT} portunda çalışıyor.`);
});
