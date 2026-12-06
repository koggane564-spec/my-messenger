// Сервер мессенджера: Express + Socket.io + Postgres (+ отдаёт сам клиент index.html)
const express = require('express');
const http = require('http');
const path = require('path');
const { Server } = require('socket.io');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const SECRET = process.env.JWT_SECRET || 'dev-secret-change-me';
const DB_URL = process.env.DATABASE_URL || 'postgres://postgres:postgres@localhost:5432/postgres';
const db = new Pool({
  connectionString: DB_URL,
  max: 5,
  ssl: /@(localhost|127\.0\.0\.1)/.test(DB_URL) ? false : { rejectUnauthorized: false },
});
db.on('error', e => console.error('pg:', e.message));
process.on('unhandledRejection', e => console.error(e));
const q = (sql, params) => db.query(sql, params).then(r => r.rows);

const SCHEMA = `
create table if not exists users(
  id serial primary key,
  username text unique not null,
  name text not null,
  pass text not null,
  last_seen timestamptz default now());
create table if not exists messages(
  id serial primary key,
  from_id int not null references users(id),
  to_id int not null references users(id),
  text text not null,
  created_at timestamptz default now(),
  read_at timestamptz);
create index if not exists messages_from on messages(from_id, to_id, id);
create index if not exists messages_to on messages(to_id, from_id, id);`;

const online = new Map(); // userId -> число открытых соединений
const norm = s => String(s || '').trim().replace(/^@/, '').toLowerCase();
const sign = u => jwt.sign({ id: u.id }, SECRET, { expiresIn: '180d' });
const pub = u => ({ id: u.id, username: u.username, name: u.name });
const auth = (req, res, next) => {
  try { req.uid = jwt.verify((req.headers.authorization || '').slice(7), SECRET).id; next(); }
  catch { res.status(401).json({ error: 'auth' }); }
};

const app = express();
app.use((req, res, next) => {
  res.set({ 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'Authorization, Content-Type' });
  req.method === 'OPTIONS' ? res.sendStatus(204) : next();
});
app.use(express.json());

app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));
app.get('/health', (req, res) => res.send('ok'));

app.post('/api/register', async (req, res) => {
  const { username, name, password } = req.body || {};
  const un = norm(username);
  if (!/^[a-z0-9_]{3,20}$/.test(un)) return res.status(400).json({ error: 'Username: 3–20 символов, латиница, цифры, _' });
  if (String(password || '').length < 6) return res.status(400).json({ error: 'Пароль — минимум 6 символов' });
  try {
    const [u] = await q('insert into users(username, name, pass) values($1, $2, $3) returning *',
      [un, String(name || '').trim().slice(0, 40) || un, await bcrypt.hash(String(password), 10)]);
    res.json({ token: sign(u), user: pub(u) });
  } catch (e) {
    res.status(400).json({ error: e.code === '23505' ? 'Этот username уже занят' : 'Ошибка регистрации' });
  }
});

app.post('/api/login', async (req, res) => {
  const { username, password } = req.body || {};
  const [u] = await q('select * from users where username = $1', [norm(username)]);
  if (!u || !(await bcrypt.compare(String(password || ''), u.pass))) return res.status(400).json({ error: 'Неверный логин или пароль' });
  res.json({ token: sign(u), user: pub(u) });
});

// Список чатов: последнее сообщение + число непрочитанных
app.get('/api/chats', auth, async (req, res) => {
  res.json(await q(`
    select u.id, u.username, u.name, m.text, m.created_at, m.from_id, m.read_at,
           (select count(*)::int from messages x where x.from_id = u.id and x.to_id = $1 and x.read_at is null) as unread
    from (select case when from_id = $1 then to_id else from_id end as peer, max(id) as last
          from messages where from_id = $1 or to_id = $1 group by 1) l
    join messages m on m.id = l.last
    join users u on u.id = l.peer
    order by m.id desc`, [req.uid]));
});

// Поиск людей по @username или имени
app.get('/api/users', auth, async (req, res) => {
  const s = '%' + norm(req.query.q).replace(/[%_\\]/g, '\\$&') + '%';
  res.json(await q(
    'select id, username, name from users where id <> $1 and (username like $2 or lower(name) like $2) limit 20',
    [req.uid, s]));
});

// История переписки с человеком
app.get('/api/messages/:id', auth, async (req, res) => {
  const peer = parseInt(req.params.id, 10);
  const [user] = await q('select id, username, name, last_seen from users where id = $1', [peer]);
  if (!user) return res.status(404).json({ error: 'Пользователь не найден' });
  const rows = await q(`select id, from_id, to_id, text, created_at, read_at from messages
    where (from_id = $1 and to_id = $2) or (from_id = $2 and to_id = $1) order by id desc limit 200`, [req.uid, peer]);
  res.json({ user, online: online.has(peer), messages: rows.reverse() });
});

app.use((err, req, res, next) => { console.error(err); res.status(500).json({ error: 'Ошибка сервера' }); });

const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*' } });

io.use((s, next) => {
  try { s.uid = jwt.verify(s.handshake.auth.token, SECRET).id; next(); }
  catch { next(new Error('auth')); }
});

io.on('connection', s => {
  const id = s.uid;
  s.join('u' + id);
  if (!online.get(id)) io.emit('presence', { id, online: true });
  online.set(id, (online.get(id) || 0) + 1);

  s.on('msg', async ({ to, text } = {}) => {
    to = parseInt(to, 10); text = String(text || '').trim().slice(0, 4000);
    if (!Number.isInteger(to) || !text) return;
    const [m] = await q('insert into messages(from_id, to_id, text) values($1, $2, $3) returning *', [id, to, text]);
    io.to('u' + to).to('u' + id).emit('msg', m);
  });

  s.on('typing', ({ to } = {}) => io.to('u' + parseInt(to, 10)).emit('typing', { from: id }));

  s.on('read', async ({ from } = {}, ack) => {
    from = parseInt(from, 10);
    const rows = await q('update messages set read_at = now() where from_id = $1 and to_id = $2 and read_at is null returning id', [from, id]);
    if (rows.length) io.to('u' + from).emit('read', { by: id, ids: rows.map(r => r.id) });
    if (typeof ack === 'function') ack();
  });

  s.on('disconnect', async () => {
    const n = (online.get(id) || 1) - 1;
    if (n > 0) return online.set(id, n);
    online.delete(id);
    const last_seen = new Date();
    io.emit('presence', { id, online: false, last_seen });
    await q('update users set last_seen = $2 where id = $1', [id, last_seen]);
  });
});

db.query(SCHEMA)
  .then(() => server.listen(process.env.PORT || 3000, () => console.log('Сервер запущен')))
  .catch(e => { console.error('Не удалось подключиться к базе:', e.message); process.exit(1); });
