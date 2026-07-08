require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const Database = require('better-sqlite3');
const path = require('path');

const app = express();
app.use(cors());
app.use(express.json());

/* ─── CONFIG ─── */
const BAZAARLINK_KEY  = process.env.BAZAARLINK_API_KEY;
const OPENROUTER_KEY  = process.env.OPENROUTER_API_KEY;
const PORT            = process.env.PORT || 3001;
const JWT_SECRET      = process.env.JWT_SECRET || 'change-me-in-production';
const ADMIN_JWT       = process.env.JWT_SECRET + '-admin';
const BAZAARLINK_MOD  = process.env.BAZAARLINK_MODEL || 'auto:free';
const OPENROUTER_MOD  = process.env.OPENROUTER_MODEL || 'google/gemini-2.5-flash';
const BAZAARLINK_BASE = 'https://bazaarlink.ai/api/v1/chat/completions';
const OPENROUTER_BASE = 'https://openrouter.ai/api/v1/chat/completions';

if (!BAZAARLINK_KEY) {
  console.error('\n❌  No BazaarLink API key found in .env\n');
  process.exit(1);
}
if (!OPENROUTER_KEY) {
  console.error('\n❌  No OpenRouter API key found in .env\n');
  process.exit(1);
}

/* ─── DATABASE ─── */
const db = new Database(path.join(__dirname, 'readforge.db'));
db.pragma('journal_mode = WAL');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL,
    surname     TEXT NOT NULL,
    email       TEXT NOT NULL UNIQUE,
    password    TEXT NOT NULL,
    created_at  TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS generations (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL REFERENCES users(id),
    type        TEXT NOT NULL,
    topic       TEXT,
    created_at  TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS saved_articles (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL REFERENCES users(id),
    title       TEXT NOT NULL,
    topic       TEXT,
    content     TEXT NOT NULL,
    difficulty  TEXT,
    word_count  INTEGER,
    saved_at    TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS admins (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL,
    email       TEXT NOT NULL UNIQUE,
    password    TEXT NOT NULL,
    created_at  TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS saved_vocabulary (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL REFERENCES users(id),
    word        TEXT NOT NULL,
    pos         TEXT,
    ipa         TEXT,
    definition  TEXT,
    synonym     TEXT,
    example     TEXT,
    level       TEXT,
    saved_at    TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(user_id, word)
  );
`);

/* ─── SEED ADMINS ─── */
(async () => {
  // Parse and seed admin accounts defined as separate environment variables (e.g., ADMIN_1_EMAIL, ADMIN_1_PASSWORD)
  try {
    let seededCount = 0;
    
    // Find all environment keys like ADMIN_1_EMAIL, ADMIN_2_EMAIL, etc.
    const keys = Object.keys(process.env).filter(key => key.match(/^ADMIN_(\d+)_EMAIL$/i));
    for (const key of keys) {
      const match = key.match(/^ADMIN_(\d+)_EMAIL$/i);
      if (match) {
        const index = match[1];
        const email = process.env[key].toLowerCase().trim();
        const password = (process.env[`ADMIN_${index}_PASSWORD`] || '').trim();
        
        if (email && password) {
          const already = db.prepare('SELECT id FROM admins WHERE email = ?').get(email);
          if (!already) {
            const hash = await bcrypt.hash(password, 10);
            db.prepare('INSERT INTO admins (name, email, password) VALUES (?, ?, ?)').run(`Admin ${index}`, email, hash);
            seededCount++;
          }
        }
      }
    }

    const count = db.prepare('SELECT COUNT(*) as count FROM admins').get().count;
    console.log(`✅ Loaded ${count} admin accounts in database`);

  } catch (e) {
    console.error('Error seeding admins from environment:', e.message);
  }
})();

/* ─── AUTH HELPERS ─── */
function signToken(user) {
  return jwt.sign({ id: user.id, email: user.email }, JWT_SECRET, { expiresIn: '7d' });
}
function signAdminToken(admin) {
  return jwt.sign({ id: admin.id, email: admin.email, isAdmin: true }, ADMIN_JWT, { expiresIn: '12h' });
}

function authMiddleware(req, res, next) {
  const header = req.headers.authorization || '';
  const token  = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Not authenticated' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired token' });
  }
}

function adminMiddleware(req, res, next) {
  const header = req.headers.authorization || '';
  const token  = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Admin not authenticated' });
  try {
    req.admin = jwt.verify(token, ADMIN_JWT);
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired admin token' });
  }
}

/* ─── AUTH ROUTES ─── */
app.post('/api/register', async (req, res) => {
  const { name, surname, email, password } = req.body;
  if (!name || !surname || !email || !password)
    return res.status(400).json({ error: 'All fields are required' });

  // Strict email check: must have format user@domain.tld
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email))
    return res.status(400).json({ error: 'Please enter a valid email address (e.g. you@example.com)' });

  if (password.length < 6)
    return res.status(400).json({ error: 'Password must be at least 6 characters' });


  const exists = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
  if (exists) return res.status(409).json({ error: 'Email already registered' });

  const hash = await bcrypt.hash(password, 10);
  const result = db.prepare(
    'INSERT INTO users (name, surname, email, password) VALUES (?, ?, ?, ?)'
  ).run(name.trim(), surname.trim(), email.toLowerCase().trim(), hash);

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(result.lastInsertRowid);
  res.json({ token: signToken(user), user: { id: user.id, name: user.name, surname: user.surname, email: user.email } });
});

app.post('/api/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password)
    return res.status(400).json({ error: 'Email and password are required' });

  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email.toLowerCase().trim());
  if (!user) return res.status(401).json({ error: 'Invalid email or password' });

  const ok = await bcrypt.compare(password, user.password);
  if (!ok) return res.status(401).json({ error: 'Invalid email or password' });

  res.json({ token: signToken(user), user: { id: user.id, name: user.name, surname: user.surname, email: user.email } });
});

app.get('/api/me', authMiddleware, (req, res) => {
  const user = db.prepare('SELECT id, name, surname, email, created_at FROM users WHERE id = ?').get(req.user.id);
  if (!user) return res.status(404).json({ error: 'User not found' });
  res.json({ user });
});

/* ─── ADMIN AUTH ─── */
app.post('/api/admin/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password)
    return res.status(400).json({ error: 'Email and password are required' });

  const admin = db.prepare('SELECT * FROM admins WHERE email = ?').get(email.toLowerCase().trim());
  if (!admin) return res.status(401).json({ error: 'Invalid email or password' });

  const ok = await bcrypt.compare(password, admin.password);
  if (!ok) return res.status(401).json({ error: 'Invalid email or password' });

  res.json({ token: signAdminToken(admin), admin: { id: admin.id, name: admin.name, email: admin.email } });
});

/* ─── ADMIN ROUTE ─── */
app.get('/api/admin/stats', adminMiddleware, (req, res) => {
  const totalUsers = db.prepare('SELECT COUNT(*) as count FROM users').get().count;
  const totalGens  = db.prepare('SELECT COUNT(*) as count FROM generations').get().count;

  const users = db.prepare(`
    SELECT u.id, u.name, u.surname, u.email, u.created_at,
           COUNT(g.id) as generations
    FROM users u
    LEFT JOIN generations g ON g.user_id = u.id
    GROUP BY u.id
    ORDER BY u.created_at DESC
  `).all();

  res.json({ totalUsers, totalGenerations: totalGens, users });
});

/* ─── ADMIN MANAGEMENT ─── */
app.get('/api/admin/list', adminMiddleware, (req, res) => {
  const admins = db.prepare('SELECT id, name, email, created_at FROM admins ORDER BY created_at DESC').all();
  res.json({ admins });
});

app.post('/api/admin/create', adminMiddleware, async (req, res) => {
  const { name, email, password } = req.body;
  if (!name || !email || !password) {
    return res.status(400).json({ error: 'Name, email and password are required' });
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) {
    return res.status(400).json({ error: 'Please enter a valid email address' });
  }
  if (password.length < 6) {
    return res.status(400).json({ error: 'Password must be at least 6 characters' });
  }

  const exists = db.prepare('SELECT id FROM admins WHERE email = ?').get(email.toLowerCase().trim());
  if (exists) {
    return res.status(409).json({ error: 'Admin email already exists' });
  }

  try {
    const hash = await bcrypt.hash(password, 10);
    const result = db.prepare(
      'INSERT INTO admins (name, email, password) VALUES (?, ?, ?)'
    ).run(name.trim(), email.toLowerCase().trim(), hash);

    res.json({ success: true, message: 'Admin account created successfully!' });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.delete('/api/admin/delete/:id', adminMiddleware, (req, res) => {
  // Prevent admin from deleting themselves
  if (parseInt(req.params.id) === req.admin.id) {
    return res.status(400).json({ error: 'You cannot delete your own admin account!' });
  }

  const result = db.prepare('DELETE FROM admins WHERE id = ?').run(req.params.id);
  res.json({ success: result.changes > 0 });
});


/* ─── AI HELPERS ─── */
async function callOpenRouter(systemPrompt, userPrompt, temperature = 0.85, maxTokens = 2000) {
  const res = await fetch(OPENROUTER_BASE, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Authorization': `Bearer ${OPENROUTER_KEY}`,
      'HTTP-Referer': 'http://localhost:3001',
      'X-Title': 'ReadForge AI'
    },
    body: JSON.stringify({
      model: OPENROUTER_MOD,
      temperature,
      max_tokens: maxTokens,
      messages: [
        { role: 'system', content: systemPrompt },
        { role: 'user',   content: userPrompt   }
      ],
      response_format: { type: 'json_object' }
    })
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err?.error?.message || `OpenRouter HTTP ${res.status}`);
  }
  const result = await res.json();
  const raw = result?.choices?.[0]?.message?.content || '';
  if (!raw.trim()) throw new Error('Empty response from OpenRouter');
  const jsonMatch = raw.match(/\{[\s\S]*\}/);
  if (!jsonMatch) throw new Error('No JSON in OpenRouter response');
  return JSON.parse(jsonMatch[0]);
}

async function callBazaarLink(systemPrompt, userPrompt, temperature = 0.6, maxTokens = 2000) {
  const res = await fetch(BAZAARLINK_BASE, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Authorization': `Bearer ${BAZAARLINK_KEY}`
    },
    body: JSON.stringify({
      model: BAZAARLINK_MOD,
      temperature,
      max_tokens: maxTokens,
      messages: [
        { role: 'system', content: systemPrompt },
        { role: 'user',   content: userPrompt   }
      ],
      response_format: { type: 'json_object' }
    })
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err?.error?.message || `BazaarLink HTTP ${res.status}`);
  }
  const result = await res.json();
  const raw = result?.choices?.[0]?.message?.content || '';
  if (!raw.trim()) throw new Error('Empty response from BazaarLink');
  const jsonMatch = raw.match(/\{[\s\S]*\}/);
  if (!jsonMatch) throw new Error('No JSON in BazaarLink response');
  return JSON.parse(jsonMatch[0]);
}

/* ─── AI ROUTES (require login) ─── */
app.post('/api/article', authMiddleware, async (req, res) => {
  const { topic } = req.body;
  if (!topic?.name) return res.status(400).json({ error: 'Missing topic' });

  const systemPrompt = `You are an expert author of English reading passages for language learners (SAT/IELTS/Academic level C1). You always respond with valid JSON only — no markdown, no extra text.`;
  const userPrompt   = `Generate a compelling, factual reading passage on the topic: "${topic.name}" — ${topic.desc}

Rules:
- Pick ONE specific, interesting real-world story, event, person, or discovery in this topic area. Make it surprising and specific.
- Write 5–6 paragraphs totaling 400–500 words. Separate each paragraph with a blank line (\\n\\n).
- Language level: C1 (advanced but clear). Writing style: journalistic and engaging.
- Include real names, dates, and numbers.

Respond ONLY with valid JSON:
{"title":"A compelling title (max 10 words)","content":"Full article. Paragraphs separated by \\n\\n","keyTakeaways":["Takeaway 1","Takeaway 2","Takeaway 3"],"difficulty":"C1"}`;

  try {
    const data = await callOpenRouter(systemPrompt, userPrompt, 0.85, 1800);
    db.prepare('INSERT INTO generations (user_id, type, topic) VALUES (?, ?, ?)').run(req.user.id, 'article', topic.name);
    res.json(data);
  } catch (e) {
    console.error('[/api/article]', e.message);
    res.status(500).json({ error: e.message });
  }
});

app.post('/api/quiz', authMiddleware, async (req, res) => {
  const { article } = req.body;
  if (!article?.title || !article?.content) return res.status(400).json({ error: 'Missing article' });

  const systemPrompt = `You are an expert English language assessment author. You always respond with valid JSON only — no markdown, no extra text.`;
  const userPrompt   = `Based on this reading passage, generate:
1. Exactly 5 comprehension questions (mix of types: main_idea, detail, inference, vocabulary, cause_effect)
2. Exactly 6 vocabulary words from the passage (advanced B2-C1 words)

TITLE: ${article.title}
CONTENT:
${article.content}

Respond ONLY with valid JSON:
{"questions":[{"type":"main_idea","question":"Text?","choices":{"A":"...","B":"...","C":"...","D":"..."},"correct":"B","explanation":"Why (1-2 sentences)."}],"vocabulary":[{"word":"Word","pos":"noun","level":"C1","ipa":"/wɜːrd/","definition":"Clear definition.","synonym":"Similar word","example":"Sentence using the word."}]}`;

  try {
    const data = await callBazaarLink(systemPrompt, userPrompt, 0.6, 2500);
    db.prepare('INSERT INTO generations (user_id, type, topic) VALUES (?, ?, ?)').run(req.user.id, 'quiz', article.title);
    res.json(data);
  } catch (e) {
    console.error('[/api/quiz]', e.message);
    res.status(500).json({ error: e.message });
  }
});

/* ─── SAVED ARTICLES ─── */
app.post('/api/articles/save', authMiddleware, (req, res) => {
  const { title, topic, content, difficulty, wordCount } = req.body;
  if (!title || !content) return res.status(400).json({ error: 'Missing title or content' });

  // Check if already saved (avoid duplicates)
  const exists = db.prepare(
    'SELECT id FROM saved_articles WHERE user_id = ? AND title = ?'
  ).get(req.user.id, title);

  if (exists) return res.json({ saved: false, message: 'Already in your library' });

  db.prepare(
    'INSERT INTO saved_articles (user_id, title, topic, content, difficulty, word_count) VALUES (?, ?, ?, ?, ?, ?)'
  ).run(req.user.id, title, topic || '', content, difficulty || '', wordCount || 0);

  res.json({ saved: true, message: 'Saved to your library!' });
});

app.get('/api/articles/saved', authMiddleware, (req, res) => {
  const articles = db.prepare(
    'SELECT id, title, topic, content, difficulty, word_count, saved_at FROM saved_articles WHERE user_id = ? ORDER BY saved_at DESC'
  ).all(req.user.id);
  res.json({ articles });
});

app.delete('/api/articles/saved/:id', authMiddleware, (req, res) => {
  const result = db.prepare(
    'DELETE FROM saved_articles WHERE id = ? AND user_id = ?'
  ).run(req.params.id, req.user.id);
  res.json({ deleted: result.changes > 0 });
});

/* ─── SAVED VOCABULARY ─── */
app.post('/api/vocab/save', authMiddleware, (req, res) => {
  const { word, pos, ipa, definition, synonym, example, level } = req.body;
  if (!word || !definition) return res.status(400).json({ error: 'Missing word or definition' });

  try {
    const exists = db.prepare(
      'SELECT id FROM saved_vocabulary WHERE user_id = ? AND word = ?'
    ).get(req.user.id, word.trim());

    if (exists) return res.json({ saved: false, message: 'Word already saved' });

    db.prepare(
      'INSERT INTO saved_vocabulary (user_id, word, pos, ipa, definition, synonym, example, level) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
    ).run(req.user.id, word.trim(), pos || '', ipa || '', definition, synonym || '', example || '', level || '');

    res.json({ saved: true, message: 'Saved to your notebook!' });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.get('/api/vocab/saved', authMiddleware, (req, res) => {
  const words = db.prepare(
    'SELECT id, word, pos, ipa, definition, synonym, example, level, saved_at FROM saved_vocabulary WHERE user_id = ? ORDER BY saved_at DESC'
  ).all(req.user.id);
  res.json({ words });
});

app.delete('/api/vocab/saved/:id', authMiddleware, (req, res) => {
  const result = db.prepare(
    'DELETE FROM saved_vocabulary WHERE id = ? AND user_id = ?'
  ).run(req.params.id, req.user.id);
  res.json({ deleted: result.changes > 0 });
});

/* ─── HEALTH ─── */

app.get('/api/health', (req, res) => {
  res.json({ 
    ok: true, 
    message: 'ReadForge AI server is running 🚀', 
    openrouterModel: OPENROUTER_MOD,
    bazaarlinkModel: BAZAARLINK_MOD
  });
});

app.listen(PORT, () => {
  console.log(`\n✅  ReadForge AI server running at http://localhost:${PORT}`);
  console.log(`   Articles (OpenRouter): Model ${OPENROUTER_MOD}`);
  console.log(`   Quiz/Vocab (BazaarLink): Model ${BAZAARLINK_MOD}`);

  console.log('\n   Open login.html to get started.\n');
});
