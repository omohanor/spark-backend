import 'dotenv/config';
import fs from 'fs';
import http from 'http';
import crypto from 'crypto';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import { rateLimit } from 'express-rate-limit';
import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';
import multer from 'multer';
import pg from 'pg';
import { WebSocketServer } from 'ws';

const {
    PORT = 3000,
        DATABASE_URL,
        JWT_SECRET,
        CLIENT_ORIGIN,
        BASE_URL = `http://localhost:${PORT}`,
        DB_SSL
} = process.env;

if (!JWT_SECRET || !DATABASE_URL) {
    throw new Error('Missing JWT_SECRET or DATABASE_URL in .env');
}

fs.mkdirSync('uploads', { recursive: true });

const pool = new pg.Pool({
    connectionString: DATABASE_URL,
    ssl: DB_SSL === 'true' ? { rejectUnauthorized: false } : undefined
});

const app = express();
app.set('trust proxy', 1);

app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));
app.use(cors({ origin: CLIENT_ORIGIN }));
app.use(express.json({ limit: '50kb' }));
app.use('/uploads', express.static('uploads'));

// ---------- Helpers ----------
const wrap = (fn) => (req, res, next) => fn(req, res, next).catch(next);
const signToken = (id) => jwt.sign({ sub: id }, JWT_SECRET, { expiresIn: '7d' });
const isEmail = (s) => typeof s === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s);

function auth(req, res, next) {
    const h = req.headers.authorization || '';
    const token = h.startsWith('Bearer ') ? h.slice(7) : null;
    try {
        req.userId = Number(jwt.verify(token, JWT_SECRET).sub);
        next();
    } catch {
        res.status(401).json({ error: 'Unauthorized' });
    }
}

async function areMatched(a, b) {
    const [x, y] = a < b ? [a, b] : [b, a];
    const { rowCount } = await pool.query(
        'SELECT 1 FROM matches WHERE user_a=$1 AND user_b=$2', [x, y]
    );
    return rowCount > 0;
}

async function isBlocked(a, b) {
    const { rowCount } = await pool.query(
        `SELECT 1 FROM blocks
     WHERE (blocker_id=$1 AND blocked_id=$2) OR (blocker_id=$2 AND blocked_id=$1)`, [a, b]
    );
    return rowCount > 0;
}

// ---------- WebSocket registry ----------
const clients = new Map(); // userId -> Set<ws>
function sendTo(userId, payload) {
    (clients.get(Number(userId)) || []).forEach((ws) => {
        if (ws.readyState === 1) ws.send(JSON.stringify(payload));
    });
}

// ---------- Health ----------
app.get('/health', (_req, res) => res.json({ ok: true }));

// ---------- Auth routes ----------
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 20 });

app.post('/api/register', authLimiter, wrap(async(req, res) => {
    const { name, age, email, password } = req.body;
    if (!name || typeof name !== 'string' || name.trim().length === 0 || name.trim().length > 50) return res.status(400).json({ error: 'Valid name required' });
    if (!Number.isInteger(age) || age < 18 || age > 120) return res.status(400).json({ error: 'You must be 18 or older' });
    if (!isEmail(email)) return res.status(400).json({ error: 'Valid email required' });
    if (typeof password !== 'string' || password.length < 8) return res.status(400).json({ error: 'Password must be at least 8 characters' });

    const hash = await bcrypt.hash(password, 12);
    try {
        const { rows } = await pool.query(
            `INSERT INTO users (email, password_hash, name, age)
       VALUES ($1,$2,$3,$4) RETURNING id`, [email.toLowerCase(), hash, name.trim(), age]
        );
        res.status(201).json({ token: signToken(rows[0].id) });
    } catch (e) {
        if (e.code === '23505') return res.status(409).json({ error: 'Email already registered' });
        throw e;
    }
}));

app.post('/api/login', authLimiter, wrap(async(req, res) => {
    const { email, password } = req.body;
    const { rows } = await pool.query(
        'SELECT id, password_hash FROM users WHERE email=$1', [String(email || '').toLowerCase()]
    );
    const ok = rows[0] && await bcrypt.compare(String(password || ''), rows[0].password_hash);
    if (!ok) return res.status(401).json({ error: 'Invalid email or password' });
    res.json({ token: signToken(rows[0].id) });
}));

// ---------- Discover ----------
app.get('/api/discover', auth, wrap(async(req, res) => {
    const me = (await pool.query('SELECT preference FROM users WHERE id=$1', [req.userId])).rows[0];
    const genderFilter = { men: 'male', women: 'female' }[me ? me.preference : null] || null;

    const { rows } = await pool.query(
        `SELECT id, name, age, bio, photo_url AS "photoUrl", interests
     FROM users
     WHERE id <> $1
       AND id NOT IN (SELECT target_id FROM swipes WHERE user_id = $1)
       AND id NOT IN (SELECT blocked_id FROM blocks WHERE blocker_id = $1
                      UNION SELECT blocker_id FROM blocks WHERE blocked_id = $1)
       AND ($2::text IS NULL OR gender = $2)
     ORDER BY random()
     LIMIT 10`, [req.userId, genderFilter]
    );
    res.json(rows);
}));

// ---------- Swipe & match ----------
app.post('/api/swipe', auth, wrap(async(req, res) => {
    const targetId = Number(req.body.targetId);
    const { type } = req.body;
    if (!Number.isInteger(targetId) || targetId === req.userId) return res.status(400).json({ error: 'Invalid target' });
    if (!['like', 'pass'].includes(type)) return res.status(400).json({ error: 'Invalid type' });
    if (await isBlocked(req.userId, targetId)) return res.status(403).json({ error: 'Not allowed' });

    await pool.query(
        `INSERT INTO swipes (user_id, target_id, type) VALUES ($1,$2,$3)
     ON CONFLICT (user_id, target_id) DO NOTHING`, [req.userId, targetId, type]
    );

    let matched = false;
    if (type === 'like') {
        const back = await pool.query(
            `SELECT 1 FROM swipes WHERE user_id=$1 AND target_id=$2 AND type='like'`, [targetId, req.userId]
        );
        if (back.rowCount) {
            const [a, b] = req.userId < targetId ? [req.userId, targetId] : [targetId, req.userId];
            await pool.query(
                'INSERT INTO matches (user_a, user_b) VALUES ($1,$2) ON CONFLICT DO NOTHING', [a, b]
            );
            matched = true;
            const names = await pool.query('SELECT id, name FROM users WHERE id = ANY($1)', [
                [req.userId, targetId]
            ]);
            const nameOf = (id) => names.rows.find((r) => r.id === id) ? r.name : null;
            sendTo(targetId, { type: 'match', name: nameOf(req.userId) });
            sendTo(req.userId, { type: 'match', name: nameOf(targetId) });
        }
    }
    res.json({ matched });
}));

// ---------- Matches & messages ----------
app.get('/api/matches', auth, wrap(async(req, res) => {
    const { rows } = await pool.query(
        `SELECT u.id, u.name, u.photo_url AS "photoUrl",
       (SELECT text FROM messages m
        WHERE (m.sender_id=$1 AND m.receiver_id=u.id) OR (m.sender_id=u.id AND m.receiver_id=$1)
        ORDER BY m.created_at DESC LIMIT 1) AS "lastMessage"
     FROM matches mt
     JOIN users u ON u.id = CASE WHEN mt.user_a=$1 THEN mt.user_b ELSE mt.user_a END
     WHERE (mt.user_a=$1 OR mt.user_b=$1)
       AND u.id NOT IN (SELECT blocked_id FROM blocks WHERE blocker_id=$1
                        UNION SELECT blocker_id FROM blocks WHERE blocked_id=$1)
     ORDER BY mt.created_at DESC`, [req.userId]
    );
    res.json(rows);
}));

app.get('/api/messages/:userId', auth, wrap(async(req, res) => {
    const other = Number(req.params.userId);
    if (!Number.isInteger(other) || !(await areMatched(req.userId, other))) {
        return res.status(403).json({ error: 'Not matched' });
    }
    const { rows } = await pool.query(
        `SELECT text, (sender_id = $1) AS "fromMe"
     FROM messages
     WHERE (sender_id=$1 AND receiver_id=$2) OR (sender_id=$2 AND receiver_id=$1)
     ORDER BY created_at ASC LIMIT 200`, [req.userId, other]
    );
    res.json(rows);
}));

// ---------- Profile & photo upload ----------
const upload = multer({
    storage: multer.diskStorage({
        destination: 'uploads/',
        filename: (_req, file, cb) => {
            const ext = { 'image/jpeg': '.jpg', 'image/png': '.png', 'image/webp': '.webp' }[file.mimetype];
            cb(null, crypto.randomUUID() + ext);
        }
    }),
    limits: { fileSize: 5 * 1024 * 1024 },
    fileFilter: (_req, file, cb) =>
        cb(null, ['image/jpeg', 'image/png', 'image/webp'].includes(file.mimetype))
});

app.put('/api/profile', auth, upload.single('photo'), wrap(async(req, res) => {
    const { name, age, preference, bio, gender, interests } = req.body;
    const pref = /^men/i.test(preference || '') ? 'men' :
        /^women/i.test(preference || '') ? 'women' : 'everyone';
    const ageNum = age ? Number(age) : null;
    if (ageNum !== null && (!Number.isInteger(ageNum) || ageNum < 18)) {
        return res.status(400).json({ error: 'Age must be 18 or older' });
    }
    const genderVal = ['male', 'female'].includes(gender) ? gender : null;
    const photoUrl = req.file ? `${BASE_URL}/uploads/${req.file.filename}` : null;
    const interestList = interests ?
        String(interests).split(',').map((s) => s.trim()).filter(Boolean).slice(0, 10) :
        null;

    await pool.query(
        `UPDATE users SET
       name       = COALESCE(NULLIF($2,''), name),
       age        = COALESCE($3, age),
       preference = $4,
       bio        = COALESCE($5, bio),
       gender     = COALESCE($6, gender),
       interests  = COALESCE($7, interests),
       photo_url  = COALESCE($8, photo_url)
     WHERE id = $1`, [req.userId, name ? name.trim() : null, ageNum, pref, bio ? bio.trim() : null, genderVal, interestList, photoUrl]
    );
    res.json({ ok: true });
}));

// ---------- Block & report ----------
app.post('/api/block/:userId', auth, wrap(async(req, res) => {
    const target = Number(req.params.userId);
    if (!Number.isInteger(target) || target === req.userId) return res.status(400).json({ error: 'Invalid user' });
    await pool.query('INSERT INTO blocks VALUES ($1,$2) ON CONFLICT DO NOTHING', [req.userId, target]);
    res.json({ ok: true });
}));

app.post('/api/report/:userId', auth, wrap(async(req, res) => {
    const target = Number(req.params.userId);
    const reason = String(req.body.reason || '').trim().slice(0, 500);
    if (!Number.isInteger(target) || !reason) return res.status(400).json({ error: 'Invalid report' });
    await pool.query(
        'INSERT INTO reports (reporter_id, reported_id, reason) VALUES ($1,$2,$3)', [req.userId, target, reason]
    );
    res.json({ ok: true });
}));

// ---------- Test endpoint (remove before going live) ----------
app.get('/api/test', async (_req, res) => {
    const result = { server: 'ok', time: new Date().toISOString() };
    try {
        const r = await pool.query('SELECT NOW() AS now');
        result.database = 'ok';
        result.dbTime = r.rows[0].now;

        const cols = await pool.query(
            `SELECT column_name FROM information_schema.columns
             WHERE table_name = 'users' ORDER BY ordinal_position`
        );
        result.usersColumns = cols.rows.map((c) => c.column_name);

        const count = await pool.query('SELECT COUNT(*) FROM users');
        result.userCount = Number(count.rows[0].count);
    } catch (err) {
        result.database = 'error';
        result.error = err.message;
    }
    res.json(result);
});

// ---------- Errors ----------
app.use((err, _req, res, _next) => {
    console.error(err);
    const tooBig = err.code === 'LIMIT_FILE_SIZE';
    res.status(tooBig ? 413 : 500).json({ error: tooBig ? 'File too large' : 'Server error', detail: err.message });
});

// ---------- HTTP + WebSocket server ----------
const server = http.createServer(app);
const wss = new WebSocketServer({ server, maxPayload: 8 * 1024 });

wss.on('connection', (ws, req) => {
    let userId;
    try {
        const token = new URL(req.url, 'http://x').searchParams.get('token');
        userId = Number(jwt.verify(token, JWT_SECRET).sub);
    } catch {
        return ws.close(1008, 'Unauthorized');
    }

    if (!clients.has(userId)) clients.set(userId, new Set());
    clients.get(userId).add(ws);

    ws.isAlive = true;
    ws.on('pong', () => { ws.isAlive = true; });

    let sent = 0;
    const reset = setInterval(() => (sent = 0), 10_000);

    ws.on('message', async (raw) => {
        try {
            if (++sent > 20) return;
            const msg = JSON.parse(raw);
            if (msg.type !== 'message') return;
            const to = Number(msg.to);
            const text = String(msg.text || '').trim();
            if (!Number.isInteger(to) || !text || text.length > 2000) return;
            if (!(await areMatched(userId, to)) || (await isBlocked(userId, to))) return;

            await pool.query(
                'INSERT INTO messages (sender_id, receiver_id, text) VALUES ($1,$2,$3)',
                [userId, to, text]
            );
            const { rows } = await pool.query('SELECT name FROM users WHERE id=$1', [userId]);
            sendTo(to, { type: 'message', from: userId, fromName: rows[0].name, text });
        } catch (e) {
            console.error('ws error', e.message);
        }
    });

    ws.on('close', () => {
        clearInterval(reset);
        clients.get(userId)?.delete(ws);
        if (!clients.get(userId)?.size) clients.delete(userId);
    });
});

// Keep-alive ping so hosts don't drop idle connections
setInterval(() => {
    wss.clients.forEach((ws) => {
        if (!ws.isAlive) return ws.terminate();
        ws.isAlive = false;
        ws.ping();
    });
}, 25_000);

server.listen(PORT, () => console.log(`Spark API running on :${PORT}`));