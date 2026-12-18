import dns from 'node:dns'
dns.setServers(['8.8.8.8', '1.1.1.1'])
import 'dotenv/config'
import express from 'express'
import cors from 'cors'
import mongoose from 'mongoose'
import bcrypt from 'bcryptjs'
import jwt from 'jsonwebtoken'
import nodemailer from 'nodemailer'

const { MONGO_URI, JWT_SECRET = 'dev-secret', ADMIN_EMAIL = 'admin@gvpihlr.edu', ADMIN_PASSWORD = 'Admin@123', CLIENT_ORIGIN = '*', PORT = 5000,
  BREVO_API_KEY, SMTP_HOST, SMTP_PORT = 587, SMTP_USER, SMTP_PASS, MAIL_FROM, MAIL_FROM_NAME = 'GVPIHLR Smart Complaint System', APP_URL = '' } = process.env
if (!MONGO_URI) { console.error('Missing MONGO_URI. Copy .env.example to .env and fill it in.'); process.exit(1) }

const S = mongoose.Schema, ID = S.Types.ObjectId
const User = mongoose.model('User', new S({
  name: String, email: { type: String, unique: true }, password: String,
  role: { type: String, enum: ['student', 'faculty', 'admin'] }, rollNo: String, department: String,
  registered: { type: Boolean, default: true },
}))
const Category = mongoose.model('Category', new S({ name: { type: String, unique: true }, department: String, faculty: { type: ID, ref: 'User', default: null } }))
const Complaint = mongoose.model('Complaint', new S({
  code: String, title: String, description: String, category: String, location: String, priority: String,
  status: { type: String, default: 'Submitted' }, evidence: String,
  student: { type: ID, ref: 'User' }, assignedTo: { type: ID, ref: 'User', default: null },
  comments: [{ by: String, role: String, text: String, at: { type: Date, default: Date.now } }],
}, { timestamps: true }))

const Notification = mongoose.model('Notification', new S({
  user: { type: ID, ref: 'User', index: true }, title: String, message: String, type: String,
  complaint: { type: ID, ref: 'Complaint', default: null }, read: { type: Boolean, default: false },
}, { timestamps: true }))

const STATUSES = ['Submitted', 'Under Review', 'In Progress', 'Resolved', 'Escalated']
const norm = (e) => String(e || '').trim().toLowerCase()
const same = (a, b) => String(a) === String(b)
const sign = (u) => jwt.sign({ id: u._id }, JWT_SECRET, { expiresIn: '7d' })
const pub = (u) => ({ _id: u._id, name: u.name, email: u.email, role: u.role, department: u.department, rollNo: u.rollNo })
const pop = (q) => q.populate('student', 'name email rollNo').populate('assignedTo', 'name email department')
const wrap = (fn) => (req, res) => fn(req, res).catch((e) => { console.error(e); res.status(500).json({ error: 'Server error' }) })
const bad = (res, msg, code = 400) => res.status(code).json({ error: msg })

const auth = (...roles) => async (req, res, next) => {
  try {
    const p = jwt.verify((req.headers.authorization || '').replace('Bearer ', ''), JWT_SECRET)
    req.user = await User.findById(p.id)
    if (!req.user || (roles.length && !roles.includes(req.user.role))) throw new Error('no')
    next()
  } catch { bad(res, 'Please log in again', 401) }
}


// ---------- notifications & email ----------
const smtp = SMTP_HOST && SMTP_USER && SMTP_PASS
  ? nodemailer.createTransport({ host: SMTP_HOST, port: Number(SMTP_PORT), secure: Number(SMTP_PORT) === 465, auth: { user: SMTP_USER, pass: SMTP_PASS } })
  : null
const esc = (t) => String(t ?? '').replace(/[&<>"]/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[ch]))

// Sends an email. Never throws: a mail failure must not break the complaint flow.
async function sendMail(to, subject, html) {
  const from = MAIL_FROM || SMTP_USER
  if (!to || !from || (!BREVO_API_KEY && !smtp)) { console.log(`[mail skipped - not configured] ${to}: ${subject}`); return }
  try {
    if (BREVO_API_KEY) {
      const r = await fetch('https://api.brevo.com/v3/smtp/email', {
        method: 'POST', headers: { 'api-key': BREVO_API_KEY, 'content-type': 'application/json', accept: 'application/json' },
        body: JSON.stringify({ sender: { name: MAIL_FROM_NAME, email: from }, to: [{ email: to }], subject, htmlContent: html }),
      })
      if (!r.ok) throw new Error(`Brevo ${r.status}: ${await r.text()}`)
    } else {
      await smtp.sendMail({ from: `"${MAIL_FROM_NAME}" <${from}>`, to, subject, html })
    }
    console.log(`[mail sent] ${to}: ${subject}`)
  } catch (e) { console.error('[mail failed]', e.message) }
}

const emailHtml = (heading, rows, link) => `<div style="font-family:Arial,sans-serif;max-width:560px;margin:auto;border:1px solid #e5e7eb;border-radius:10px;overflow:hidden">
<div style="background:#0B1F3A;color:#fff;padding:16px 20px"><b style="color:#E0B04A">GVPIHLR</b> &nbsp;|&nbsp; Smart Complaint System</div>
<div style="padding:20px;color:#1f2937"><h2 style="margin:0 0 12px;color:#0B1F3A">${esc(heading)}</h2>
<table style="width:100%;border-collapse:collapse;font-size:14px">${rows.map(([k, v]) => `<tr><td style="padding:6px 0;color:#6b7280;width:120px">${esc(k)}</td><td style="padding:6px 0"><b>${esc(v)}</b></td></tr>`).join('')}</table>
${link ? `<p style="margin-top:20px"><a href="${esc(link)}" style="background:#0B1F3A;color:#fff;padding:10px 18px;border-radius:8px;text-decoration:none">Open complaint</a></p>` : ''}
</div></div>`

const notify = (user, title, message, type, complaint) =>
  user ? Notification.create({ user, title, message, type, complaint: complaint || null }).catch((e) => console.error('notify failed', e.message)) : null

// Tell a faculty member (in-app + email) that a complaint is now assigned to them.
async function notifyAssigned(c) {
  const f = c.assignedTo?.email ? c.assignedTo : c.assignedTo ? await User.findById(c.assignedTo) : null
  if (!f) return
  await notify(f._id, `New complaint #${c.code} assigned`, `${c.title} (${c.priority} priority, ${c.category})`, 'assigned', c._id)
  const link = APP_URL ? `${APP_URL.replace(/\/$/, '')}/#/faculty/complaint/${c._id}` : ''
  sendMail(f.email, `[GVPIHLR] New complaint #${c.code} assigned to you`, emailHtml('A complaint has been assigned to you', [
    ['Complaint ID', `#${c.code}`], ['Title', c.title], ['Category', c.category], ['Priority', c.priority], ['Location', c.location || '-'], ['Student', c.student?.name || '-'],
  ], link))
}
const notifyAdmins = async (title, message, type, complaint) => {
  const admins = await User.find({ role: 'admin' }).select('_id')
  await Promise.all(admins.map((a) => notify(a._id, title, message, type, complaint)))
}

const app = express()
app.use(cors({ origin: CLIENT_ORIGIN === '*' ? true : CLIENT_ORIGIN.split(',').map((s) => s.trim()) }))
app.use(express.json({ limit: '8mb' }))
app.get('/', (_q, res) => res.json({ ok: true, service: 'Smart Complaint System API' }))

// ---------- auth ----------
app.post('/api/auth/register', wrap(async (req, res) => {
  const { name, rollNo, password } = req.body, email = norm(req.body.email)
  if (!name || !email || !password || password.length < 6) return bad(res, 'Name, email and a password of 6+ characters are required')
  if (await User.findOne({ email })) return bad(res, 'This email is already registered', 409)
  const u = await User.create({ name, email, rollNo, password: await bcrypt.hash(password, 10), role: 'student' })
  res.json({ token: sign(u), user: pub(u) })
}))

app.post('/api/auth/register-faculty', wrap(async (req, res) => {
  const { password } = req.body
  const u = await User.findOne({ email: norm(req.body.email), role: 'faculty' })
  if (!u) return bad(res, 'This email was not added by the admin. Ask the admin to add you first.', 403)
  if (u.registered) return bad(res, 'You are already registered. Please log in.', 409)
  if (!password || password.length < 6) return bad(res, 'Password must be at least 6 characters')
  u.password = await bcrypt.hash(password, 10); u.registered = true; await u.save()
  res.json({ token: sign(u), user: pub(u) })
}))

app.post('/api/auth/login', wrap(async (req, res) => {
  const id = String(req.body.email || '').trim()
  const u = await User.findOne({ $or: [{ email: norm(id) }, { rollNo: id }] })
  const ok = u && u.registered && u.password && (await bcrypt.compare(req.body.password || '', u.password))
  if (!ok || (req.body.role && u.role !== req.body.role)) return bad(res, 'Wrong email, password or role', 401)
  res.json({ token: sign(u), user: pub(u) })
}))

app.get('/api/auth/me', auth(), (req, res) => res.json(pub(req.user)))

// ---------- categories & faculty (admin) ----------
app.get('/api/categories', auth(), wrap(async (_q, res) => res.json(await Category.find().populate('faculty', 'name email').sort('_id'))))

app.post('/api/categories', auth('admin'), wrap(async (req, res) => {
  const name = String(req.body.name || '').trim()
  if (!name) return bad(res, 'Category name is required')
  if (await Category.findOne({ name })) return bad(res, 'Category already exists', 409)
  res.json(await Category.create({ name, department: req.body.department || 'Administration' }))
}))

app.patch('/api/categories/:id', auth('admin'), wrap(async (req, res) => {
  const cat = await Category.findById(req.params.id)
  if (!cat) return bad(res, 'Category not found', 404)
  cat.faculty = req.body.faculty || null
  if (req.body.department) cat.department = req.body.department
  await cat.save()
  if (cat.faculty) {
    const pending = await Complaint.find({ category: cat.name, assignedTo: null }).select('_id')
    await Complaint.updateMany({ category: cat.name, assignedTo: null }, { assignedTo: cat.faculty })
    for (const p of pending) await notifyAssigned(await fresh(p._id))
  }
  res.json(await cat.populate('faculty', 'name email'))
}))

app.get('/api/faculty', auth('admin'), wrap(async (_q, res) => res.json(await User.find({ role: 'faculty' }).select('-password').sort('_id'))))

app.post('/api/faculty', auth('admin'), wrap(async (req, res) => {
  const { name, department } = req.body, email = norm(req.body.email)
  if (!name || !email) return bad(res, 'Name and email are required')
  if (await User.findOne({ email })) return bad(res, 'This email already exists', 409)
  const u = await User.create({ name, email, department, role: 'faculty', registered: false })
  res.json(pub(u))
}))

app.delete('/api/faculty/:id', auth('admin'), wrap(async (req, res) => {
  await User.deleteOne({ _id: req.params.id, role: 'faculty' })
  await Category.updateMany({ faculty: req.params.id }, { faculty: null })
  res.json({ ok: true })
}))

// ---------- complaints ----------
const canSee = (u, c) => u.role === 'admin' || (u.role === 'student' && same(c.student._id, u._id)) || (u.role === 'faculty' && c.assignedTo && same(c.assignedTo._id, u._id))
async function getC(req, res) {
  let c = null
  try { c = await pop(Complaint.findById(req.params.id)) } catch { /* bad id */ }
  if (!c || !canSee(req.user, c)) { bad(res, 'Complaint not found', 404); return null }
  return c
}
const fresh = (id) => pop(Complaint.findById(id))

app.get('/api/complaints', auth(), wrap(async (req, res) => {
  const r = req.user.role
  const filter = r === 'student' ? { student: req.user._id } : r === 'faculty' ? { assignedTo: req.user._id } : {}
  res.json(await pop(Complaint.find(filter).select('-evidence -comments').sort('-createdAt')))
}))

app.post('/api/complaints', auth('student'), wrap(async (req, res) => {
  const { title, description, category, location, priority, evidence } = req.body
  if (!title || !description || !category) return bad(res, 'Category, title and description are required')
  const cat = await Category.findOne({ name: category })
  const n = await Complaint.countDocuments()
  const c = await Complaint.create({
    code: `C${String(123 + n).padStart(5, '0')}`, title, description, category, location, evidence,
    priority: ['Low', 'Medium', 'High', 'Urgent'].includes(priority) ? priority : 'Low',
    student: req.user._id, assignedTo: cat?.faculty || null,
  })
  const full = await fresh(c._id)
  if (full.assignedTo) await notifyAssigned(full)
  else await notifyAdmins(`New unassigned complaint #${full.code}`, `${full.title} (${full.category}) needs a faculty member`, 'new', full._id)
  await notify(req.user._id, `Complaint #${full.code} submitted`, full.assignedTo ? `Assigned to ${full.assignedTo.name}` : 'Waiting for admin assignment', 'submitted', full._id)
  res.json(full)
}))

app.get('/api/complaints/:id', auth(), wrap(async (req, res) => { const c = await getC(req, res); if (c) res.json(c) }))

app.patch('/api/complaints/:id/status', auth('faculty', 'admin'), wrap(async (req, res) => {
  const c = await getC(req, res); if (!c) return
  if (!STATUSES.includes(req.body.status)) return bad(res, 'Invalid status')
  c.status = req.body.status
  c.comments.push({ by: 'System', role: 'system', text: `Status changed to ${c.status} by ${req.user.name}` })
  await c.save()
  await notify(c.student._id, `Complaint #${c.code} is now ${c.status}`, `Updated by ${req.user.name}`, 'status', c._id)
  if (req.user.role === 'admin' && c.assignedTo) await notify(c.assignedTo._id, `Complaint #${c.code} is now ${c.status}`, `Updated by ${req.user.name}`, 'status', c._id)
  res.json(await fresh(c._id))
}))

app.patch('/api/complaints/:id/assign', auth('admin'), wrap(async (req, res) => {
  const c = await getC(req, res); if (!c) return
  const before = c.assignedTo?._id
  c.assignedTo = req.body.assignedTo || null; await c.save()
  const full = await fresh(c._id)
  if (full.assignedTo && !same(before, full.assignedTo._id)) {
    await notifyAssigned(full)
    await notify(full.student._id, `Complaint #${full.code} assigned`, `Now handled by ${full.assignedTo.name}`, 'assigned', full._id)
  }
  res.json(full)
}))

app.post('/api/complaints/:id/comments', auth(), wrap(async (req, res) => {
  const c = await getC(req, res); if (!c) return
  const text = String(req.body.text || '').trim()
  if (!text) return bad(res, 'Write something first')
  c.comments.push({ by: req.user.name, role: req.user.role, text }); await c.save()
  const targets = new Map()
  if (req.user.role !== 'student') targets.set(String(c.student._id), c.student._id)
  if (c.assignedTo && !same(c.assignedTo._id, req.user._id)) targets.set(String(c.assignedTo._id), c.assignedTo._id)
  for (const id of targets.values()) await notify(id, `New comment on #${c.code}`, `${req.user.name}: ${text.slice(0, 80)}`, 'comment', c._id)
  res.json(await fresh(c._id))
}))

// ---------- notifications ----------
app.get('/api/notifications', auth(), wrap(async (req, res) => {
  const [items, unread] = await Promise.all([
    Notification.find({ user: req.user._id }).sort('-createdAt').limit(30),
    Notification.countDocuments({ user: req.user._id, read: false }),
  ])
  res.json({ items, unread })
}))
app.patch('/api/notifications/read-all', auth(), wrap(async (req, res) => { await Notification.updateMany({ user: req.user._id, read: false }, { read: true }); res.json({ ok: true }) }))
app.patch('/api/notifications/:id/read', auth(), wrap(async (req, res) => { await Notification.updateOne({ _id: req.params.id, user: req.user._id }, { read: true }); res.json({ ok: true }) }))
app.delete('/api/notifications', auth(), wrap(async (req, res) => { await Notification.deleteMany({ user: req.user._id }); res.json({ ok: true }) }))

// ---------- start ----------
const DEFAULTS = [['Water Supply', 'Maintenance'], ['Lab Equipment', 'Technical Support'], ['Hostel', 'Hostel Administration'], ['Mess & Canteen', 'Food Services'], ['Classroom / Infrastructure', 'Infrastructure'], ['Electrical', 'Maintenance'], ['Internet / Wi-Fi', 'IT Department'], ['Transport', 'Transport'], ['Cleanliness / Sanitation', 'Housekeeping'], ['Other', 'Administration']]
await mongoose.connect(MONGO_URI)
for (const [name, department] of DEFAULTS) await Category.updateOne({ name }, { $setOnInsert: { department } }, { upsert: true })
if (!(await User.findOne({ role: 'admin' }))) await User.create({ name: 'Admin User', email: norm(ADMIN_EMAIL), password: await bcrypt.hash(ADMIN_PASSWORD, 10), role: 'admin' })
app.listen(PORT, () => console.log(`API running on port ${PORT}`))