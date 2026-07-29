const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const multer = require('multer');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const compression = require('compression');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 1088;
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const isProduction = process.env.NODE_ENV === 'production';

const DATA_DIR = path.join(__dirname, 'data');
const UPLOADS_DIR = path.join(__dirname, 'uploads');

// ─── Compression ───
app.use(compression());

// ─── Security headers ───
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      fontSrc: ["'self'", "https://fonts.gstatic.com"],
      imgSrc: ["'self'", "data:", "blob:"],
      scriptSrc: ["'self'", "'unsafe-inline'"],
      frameAncestors: ["'self'"],
      connectSrc: ["'self'"],
    }
  },
  crossOriginEmbedderPolicy: false,
}));

// ─── Rate limiting ───
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  message: 'Demasiados intentos. Espera 15 minutos.',
  standardHeaders: true,
  legacyHeaders: false,
});

const generalLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 200,
  standardHeaders: true,
  legacyHeaders: false,
});

app.use(generalLimiter);

// ─── Data helpers ───
function readJSON(filename) {
  try {
    const filePath = path.join(DATA_DIR, path.basename(filename));
    if (!fs.existsSync(filePath)) return null;
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch (e) {
    return null;
  }
}

function writeJSON(filename, data) {
  const filePath = path.join(DATA_DIR, path.basename(filename));
  fs.writeFileSync(filePath, JSON.stringify(data, null, 2), 'utf8');
}

function sanitize(str) {
  if (!str || typeof str !== 'string') return '';
  return str.replace(/[<>]/g, '').trim();
}

// ─── File upload ───
const ALLOWED_MIMES = ['image/jpeg', 'image/png', 'image/webp', 'image/gif', 'audio/mpeg', 'audio/mp4', 'audio/ogg', 'audio/wav'];

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, UPLOADS_DIR),
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname).replace(/[^a-zA-Z0-9.]/g, '').substring(0, 6);
    const safeName = Date.now() + '-' + crypto.randomBytes(4).toString('hex') + ext;
    cb(null, safeName);
  }
});

const upload = multer({
  storage,
  limits: { fileSize: 10 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    if (ALLOWED_MIMES.includes(file.mimetype)) {
      cb(null, true);
    } else {
      cb(new Error('Tipo de archivo no permitido. Usa JPEG, PNG, WebP, GIF o MP3.'));
    }
  }
});

// ─── CSRF token ───
function generateCSRF() {
  return crypto.randomBytes(16).toString('hex');
}

function csrfCheck(req, res, next) {
  if (req.method === 'GET') return next();
  const token = req.body._csrf || req.headers['x-csrf-token'];
  if (token && token === req.session.csrf) return next();
  if (!isProduction) return next(); // Skip in dev for easier testing
  res.status(403).send('CSRF token inválido');
}

// ─── Middleware ───
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: true, limit: '1mb' }));
app.use(express.static(path.join(__dirname, 'public'), { dotfiles: 'deny' }));
app.use('/uploads', express.static(UPLOADS_DIR, { dotfiles: 'deny' }));
app.use(session({
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    maxAge: 24 * 60 * 60 * 1000,
    httpOnly: true,
    sameSite: 'lax',
    secure: isProduction
  }
}));

app.use(csrfCheck);

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

// CSRF token (after session)
app.use((req, res, next) => {
  if (req.session && !req.session.csrf) req.session.csrf = generateCSRF();
  if (req.session) res.locals.csrfToken = req.session.csrf;
  next();
});

function csrfCheck(req, res, next) {
  if (req.method === 'GET') return next();
  const token = req.body._csrf || req.headers['x-csrf-token'];
  if (token && token === req.session.csrf) return next();
  if (!isProduction) return next();
  res.status(403).send('CSRF token inválido');
}

// Disable X-Powered-By
app.disable('x-powered-by');

// Block access to data files
app.use('/data', (req, res) => res.status(403).send('Acceso denegado'));

function isAdmin(req, res, next) {
  if (req.session && req.session.isAdmin) return next();
  if (req.headers['content-type'] && req.headers['content-type'].includes('json')) {
    return res.status(401).json({ error: 'No autorizado' });
  }
  res.redirect('/login');
}

// RSVP search rate limiter
const rsvpSearchLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 30,
  message: 'Demasiadas búsquedas. Espera 15 minutos.',
  standardHeaders: true,
  legacyHeaders: false,
});

app.get('/', (req, res) => {
  const config = readJSON('config.json');
  const guests = readJSON('guests.json');
  res.render('index', { config, guests, query: req.query });
});

app.get('/rsvp', (req, res) => {
  const config = readJSON('config.json');
  const guests = readJSON('guests.json');

  if (req.query.g) {
    const guestId = parseInt(req.query.g);
    const guest = guests.find(g => g.id === guestId);
    if (guest) {
      const names = guest.names.split(',').map(n => n.trim()).filter(Boolean);
      if (!guest.invitees || guest.invitees.length === 0) {
        guest.invitees = names.map(name => ({
          name, status: 'pending', intolerances: '', allergies: '', travelQuote: null
        }));
      }
      return res.render('rsvp', {
        config, guests, guest, invitees: guest.invitees, message: null, error: null, directLink: true
      });
    }
    // Invalid guest ID - show generic error
    return res.render('rsvp', { config, guests, guest: null, invitees: null, message: null, error: 'Invitación no encontrada. Revisa el enlace.', directLink: false });
  }

  res.render('rsvp', { config, guests, guest: null, invitees: null, message: null, error: null, directLink: false });
});

app.post('/rsvp/search', rsvpSearchLimiter, (req, res) => {
  const config = readJSON('config.json');
  const guests = readJSON('guests.json');
  const searchName = req.body.searchName?.trim().toLowerCase();

  const guest = guests.find(g =>
    g.name.toLowerCase().includes(searchName) ||
    g.names.toLowerCase().includes(searchName) ||
    g.email?.toLowerCase().includes(searchName)
  );

  if (!guest) {
    return res.render('rsvp', { config, guests, guest: null, invitees: null, message: null, error: 'No encontramos tu invitación. Prueba con otro nombre.', directLink: false });
  }

  // Redirect with guest ID so invitee list appears
  res.redirect('/rsvp?g=' + guest.id);
});

app.post('/rsvp/confirm/:id', rsvpSearchLimiter, (req, res) => {
  const config = readJSON('config.json');
  const guests = readJSON('guests.json');
  const guestId = parseInt(req.params.id);
  const idx = guests.findIndex(g => g.id === guestId);

  if (idx === -1) {
    return res.render('rsvp', { config, guests, guest: null, invitees: null, message: null, error: 'Invitado no encontrado.', directLink: false });
  }

  const { message: guestMessage, intolerances, allergies, transportNeeded, songSuggestion, travelQuote } = req.body;

  // Process individual invitee statuses
  const invitees = guests[idx].invitees || [];
  let totalYes = 0;
  invitees.forEach((inv, i) => {
    const statusKey = 'invitee_' + i;
    inv.status = req.body[statusKey] || inv.status || 'pending';
    if (inv.status === 'yes') totalYes++;
    inv.intolerances = req.body['invitee_intol_' + i] || inv.intolerances || '';
    inv.allergies = req.body['invitee_allerg_' + i] || inv.allergies || '';
  });

  guests[idx] = {
    ...guests[idx],
    status: totalYes > 0 ? 'yes' : (req.body.confirmAll === 'no' ? 'no' : 'pending'),
    attendees: totalYes || parseInt(req.body.attendees) || 0,
    intolerances: intolerances || '',
    allergies: allergies || '',
    transportNeeded: transportNeeded === 'on' || transportNeeded === 'true',
    songSuggestion: songSuggestion || '',
    message: guestMessage || '',
    travelQuote: travelQuote || null,
    invitees,
    confirmedAt: new Date().toISOString()
  };

  writeJSON('guests.json', guests);

  const actionMsg = totalYes > 0 ? '¡Gracias por confirmar! Os esperamos con ilusión.' : 'Gracias por avisarnos. Sentimos que no podáis venir.';
  res.render('rsvp', {
    config: readJSON('config.json'),
    guests: readJSON('guests.json'),
    guest: guests[idx],
    invitees: guests[idx].invitees,
    message: actionMsg,
    error: null,
    directLink: true
  });
});

app.get('/login', (req, res) => {
  res.render('login', { error: null });
});

app.post('/login', loginLimiter, (req, res) => {
  const { username, password } = req.body;
  const users = readJSON('users.json');
  const user = users.find(u => u.username === username);

  if (!user || !bcrypt.compareSync(password, user.password)) {
    return res.render('login', { error: 'Usuario o contraseña incorrectos' });
  }

  // Regenerate session to prevent session fixation
  req.session.regenerate((err) => {
    if (err) return res.redirect('/login');
    req.session.isAdmin = true;
    req.session.user = { id: user.id, username: user.username, name: user.name };
    res.redirect('/admin');
  });
});

app.get('/logout', (req, res) => {
  req.session.destroy((err) => {
    res.clearCookie('connect.sid', { path: '/' });
    res.redirect('/');
  });
});

app.get('/admin', isAdmin, (req, res) => {
  const config = readJSON('config.json');
  const guests = readJSON('guests.json');
  const users = readJSON('users.json');
  const msg = req.query.message || null;
  const err = req.query.error || null;
  res.render('admin', {
    config,
    guests,
    users: users.map(u => ({ ...u, password: '' })),
    message: msg,
    error: err,
    tab: req.query.tab || 'general',
    waLink: (guest) => {
      const base = (config.whatsapp && config.whatsapp.link) || 'http://localhost:1088';
      const fullLink = base + '/rsvp?g=' + guest.id;
      const msg = (config.whatsapp && config.whatsapp.message) || 'Hola {names}!\n\nEstais invitados a nuestra boda K & J.\n\nConfirma tu asistencia aqui:\n{link}';
      const body = msg.replace('{names}', guest.names || guest.name).replace('{link}', fullLink);
      const encoded = encodeURIComponent(body);
      const phone = guest.phone ? guest.phone.replace(/[^0-9+]/g, '') : '';
      // Use wa.me with phone, or just encode the text for click-to-chat
      if (phone) return 'https://wa.me/' + phone + '?text=' + encoded;
      return 'https://wa.me/?text=' + encoded;
    },
    waCopyText: (guest) => {
      const base = (config.whatsapp && config.whatsapp.link) || 'http://localhost:1088';
      const fullLink = base + '/rsvp?g=' + guest.id;
      const msg = (config.whatsapp && config.whatsapp.message) || 'Hola {names}!\n\nEstais invitados a nuestra boda K & J.\n\nConfirma tu asistencia aqui:\n{link}';
      return msg.replace('{names}', guest.names || guest.name).replace('{link}', fullLink);
    }
  });
});

app.post('/admin/config', isAdmin, (req, res) => {
  let config = readJSON('config.json');
  const { section, ...data } = req.body;

  const dataKeys = Object.keys(data);
  for (const key of dataKeys) {
    if (key === 'showCountdown') {
      config.hero.showCountdown = data[key] === 'on' || data[key] === 'true';
      continue;
    }
    if (key.startsWith('hero.')) {
      const subkey = key.split('.')[1];
      if (subkey === 'showCountdown') {
        config.hero.showCountdown = data[key] === 'on' || data[key] === 'true';
      } else if (subkey === 'height') {
        config.hero.height = parseInt(data[key]) || 100;
      } else {
        config.hero[subkey] = data[key];
      }
      continue;
    }
    if (key.startsWith('quote.')) {
      const subkey = key.split('.')[1];
      config.quote[subkey] = data[key];
      continue;
    }
    if (key.startsWith('ceremony.')) {
      const subkey = key.split('.')[1];
      if (subkey === 'show') {
        config.ceremony.show = data[key] === 'on' || data[key] === 'true';
      } else {
        config.ceremony[subkey] = data[key];
      }
      continue;
    }
    if (key.startsWith('celebration.')) {
      const subkey = key.split('.')[1];
      if (subkey === 'show') {
        config.celebration.show = data[key] === 'on' || data[key] === 'true';
      } else {
        config.celebration[subkey] = data[key];
      }
      continue;
    }
    if (key.startsWith('rsvp.')) {
      config.rsvp[key.split('.')[1]] = data[key];
      continue;
    }
    if (key.startsWith('gallery.')) {
      const subkey = key.split('.')[1];
      if (subkey === 'show') {
        config.gallery.show = data[key] === 'on' || data[key] === 'true';
      } else {
        config.gallery[subkey] = data[key];
      }
      continue;
    }
    if (key.startsWith('party.music.')) {
      const subkey = key.split('.')[2];
      if (subkey === 'show') {
        config.party.music.show = data[key] === 'on' || data[key] === 'true';
      } else {
        config.party.music[subkey] = data[key];
      }
      continue;
    }
    if (key.startsWith('party.dresscode.')) {
      const subkey = key.split('.')[2];
      if (subkey === 'show') {
        config.party.dresscode.show = data[key] === 'on' || data[key] === 'true';
      } else {
        config.party.dresscode[subkey] = data[key];
      }
      continue;
    }
    if (key.startsWith('party.tips.')) {
      const subkey = key.split('.')[2];
      if (subkey === 'show') {
        config.party.tips.show = data[key] === 'on' || data[key] === 'true';
      } else {
        config.party.tips[subkey] = data[key];
      }
      continue;
    }
    if (key.startsWith('party.')) {
      config.party[key.split('.')[1]] = data[key];
      continue;
    }
    if (key.startsWith('gifts.')) {
      const subkey = key.split('.')[1];
      if (subkey === 'show') {
        config.gifts.show = data[key] === 'on' || data[key] === 'true';
      } else {
        config.gifts[subkey] = data[key];
      }
      continue;
    }
    if (key.startsWith('hashtag.')) {
      const subkey = key.split('.')[1];
      if (subkey === 'show') {
        config.hashtag.show = data[key] === 'on' || data[key] === 'true';
      } else {
        config.hashtag[subkey] = data[key];
      }
      continue;
    }
    if (key.startsWith('sharing.')) {
      const subkey = key.split('.')[1];
      if (subkey === 'show') {
        if (!config.sharing) config.sharing = {};
        config.sharing.show = data[key] === 'on' || data[key] === 'true';
      } else {
        if (!config.sharing) config.sharing = {};
        config.sharing[subkey] = data[key];
      }
      continue;
    }
    if (key.startsWith('hotels.')) {
      const subkey = key.split('.')[1];
      if (subkey === 'show') {
        if (!config.hotels) config.hotels = { items: [] };
        config.hotels.show = data[key] === 'on' || data[key] === 'true';
      } else {
        if (!config.hotels) config.hotels = { items: [] };
        config.hotels[subkey] = data[key];
      }
      continue;
    }
    if (key.startsWith('whatsapp.')) {
      const subkey = key.split('.')[1];
      if (!config.whatsapp) config.whatsapp = {};
      config.whatsapp[subkey] = data[key];
      continue;
    }
    if (key.startsWith('colors.')) {
      config.colors[key.split('.')[1]] = data[key];
      continue;
    }
    if (key.startsWith('footer.')) {
      if (key.split('.')[1] === 'musicEnabled') {
        config.footer[key.split('.')[1]] = data[key] === 'on' || data[key] === 'true';
      } else {
        config.footer[key.split('.')[1]] = data[key];
      }
      continue;
    }
    if (key.startsWith('fonts.')) {
      config.fonts[key.split('.')[1]] = data[key];
      continue;
    }
    if (key === 'names.name1') config.names.name1 = data[key];
    else if (key === 'names.name2') config.names.name2 = data[key];
    else if (key === 'siteTitle') config.siteTitle = data[key];
    else if (key === 'backgroundImage' || key === 'couplePhoto' || key === 'musicUrl') {
      config[key] = data[key];
    }
  }

  writeJSON('config.json', config);
  res.redirect('/admin?tab=' + (req.body._tab || 'general') + '&message=Configuración guardada correctamente');
});

app.post('/admin/upload', isAdmin, upload.single('file'), (req, res) => {
  if (!req.file) {
    return res.redirect('/admin?tab=files&error=No se seleccionó archivo');
  }

  const config = readJSON('config.json');
  const field = req.body.field;
  const section = req.body.section || '';
  const fileUrl = '/uploads/' + req.file.filename;

  if (field === 'backgroundImage') {
    config.backgroundImage = fileUrl;
    config.backgroundSettings = { scale: 1, blur: 0, brightness: 100, contrast: 100, saturation: 100, grayscale: 0, sepia: 0, posX: 50, posY: 35, rotation: 0, overlayOpacity: 40 };
    config.backgroundMobileSettings = { scale: 1.2, blur: 0, brightness: 100, contrast: 100, saturation: 100, grayscale: 0, sepia: 0, posX: 50, posY: 40, rotation: 0, overlayOpacity: 40 };
  } else if (field === 'musicUrl') {
    config.musicUrl = fileUrl;
  } else if (field === 'gallery') {
    config.gallery.photos.push(fileUrl);
  } else if (field === 'sectionImage' && config[section]) {
    if (!config[section].images) config[section].images = [];
    config[section].images.push({ url: fileUrl, scale: 1, blur: 0, brightness: 100, contrast: 100, saturation: 100, grayscale: 0, sepia: 0, posX: 50, posY: 50, rotation: 0, overlayOpacity: 40 });
  }

  writeJSON('config.json', config);
  res.redirect('/admin?tab=files&message=Archivo subido correctamente');
});

app.post('/admin/gallery/remove', isAdmin, (req, res) => {
  const config = readJSON('config.json');
  const photoUrl = req.body.photoUrl;
  config.gallery.photos = config.gallery.photos.filter(p => p !== photoUrl);
  writeJSON('config.json', config);
  res.json({ success: true });
});

app.post('/admin/image-settings', isAdmin, (req, res) => {
  const config = readJSON('config.json');
  const { field, mode, scale, blur, brightness, contrast, saturation, grayscale, sepia, posX, posY, rotation, overlayOpacity, focusBlur, focusSize, focusX, focusY, focusShape } = req.body;

  const settings = {
    scale: parseFloat(scale) || 1,
    blur: parseInt(blur) || 0,
    brightness: parseInt(brightness) || 100,
    contrast: parseInt(contrast) || 100,
    saturation: parseInt(saturation) || 100,
    grayscale: parseInt(grayscale) || 0,
    sepia: parseInt(sepia) || 0,
    posX: parseInt(posX) || 50,
    posY: parseInt(posY) || 50,
    rotation: parseInt(rotation) || 0,
    overlayOpacity: parseInt(overlayOpacity) || 40,
    focusBlur: focusBlur === 'true' || focusBlur === true,
    focusSize: parseInt(focusSize) || 40,
    focusX: parseInt(focusX) || 50,
    focusY: parseInt(focusY) || 40,
    focusShape: focusShape || 'circle'
  };

  if (field === 'background') {
    if (mode === 'mobile') {
      config.backgroundMobileSettings = settings;
    } else {
      config.backgroundSettings = settings;
    }
  } else if (field === 'ceremony' || field === 'celebration') {
    const idx = parseInt(req.body.index) || 0;
    if (config[field] && config[field].images && config[field].images[idx]) {
      config[field].images[idx] = { ...config[field].images[idx], ...settings };
    }
  }

  writeJSON('config.json', config);
  res.json({ success: true });
});

app.post('/admin/section-image/remove', isAdmin, (req, res) => {
  const config = readJSON('config.json');
  const { section, index } = req.body;
  const idx = parseInt(index);
  if (config[section] && config[section].images && config[section].images[idx]) {
    config[section].images.splice(idx, 1);
    writeJSON('config.json', config);
  }
  res.json({ success: true });
});

app.post('/admin/hotel/add', isAdmin, (req, res) => {
  const config = readJSON('config.json');
  const { name, address, phone, web, notes } = req.body;
  if (!config.hotels) config.hotels = { title: '', description: '', show: true, items: [] };
  if (!config.hotels.items) config.hotels.items = [];
  config.hotels.items.push({ name, address: address || '', phone: phone || '', web: web || '', notes: notes || '' });
  writeJSON('config.json', config);
  res.redirect('/admin?tab=hotels&message=Hotel añadido');
});

app.post('/admin/hotel/edit/:index', isAdmin, (req, res) => {
  const config = readJSON('config.json');
  const idx = parseInt(req.params.index);
  const { name, address, phone, web, notes } = req.body;
  if (config.hotels && config.hotels.items && config.hotels.items[idx]) {
    config.hotels.items[idx] = { name, address: address || '', phone: phone || '', web: web || '', notes: notes || '' };
    writeJSON('config.json', config);
  }
  res.redirect('/admin?tab=hotels&message=Hotel actualizado');
});

app.post('/admin/hotel/delete/:index', isAdmin, (req, res) => {
  const config = readJSON('config.json');
  const idx = parseInt(req.params.index);
  if (config.hotels && config.hotels.items && config.hotels.items[idx]) {
    config.hotels.items.splice(idx, 1);
    writeJSON('config.json', config);
  }
  res.redirect('/admin?tab=hotels&message=Hotel eliminado');
});

app.post('/admin/preview-save', isAdmin, (req, res) => {
  const config = readJSON('config.json');
  let changes = req.body.changes;
  let globalColors = req.body.globalColors;

  // Parse if string (from form submit)
  if (typeof changes === 'string') {
    try { changes = JSON.parse(changes); } catch(e) { changes = {}; }
  }
  if (typeof globalColors === 'string') {
    try { globalColors = JSON.parse(globalColors); } catch(e) { globalColors = {}; }
  }

  changes = changes || {};
  globalColors = globalColors || {};

  // Map section HTML changes to main config fields
  const textMap = {
    quote: { key: 'quote', field: 'text' },
    rsvp: { key: 'rsvp', field: 'description' },
    party: { key: 'party', field: 'description' },
    gifts: { key: 'gifts', field: 'description' },
    sharing: { key: 'sharing', field: 'description' },
    hotels: { key: 'hotels', field: 'description' },
    gallery: { key: 'gallery', field: 'description' },
    hero: { key: 'hero', field: 'title' }
  };

  if (!config.sectionSettings) config.sectionSettings = {};

  for (const [id, settings] of Object.entries(changes)) {
    if (id === '_global') continue;
    if (!config.sectionSettings[id]) config.sectionSettings[id] = {};
    Object.assign(config.sectionSettings[id], settings);

    if (settings.html && textMap[id]) {
      const { key, field } = textMap[id];
      if (!config[key]) config[key] = {};
      const tmp = settings.html.replace(/<[^>]*>/g, '').trim();
      if (tmp) config[key][field] = tmp;
    }
  }

  if (Object.keys(globalColors).length > 0) {
    if (!config.previewColors) config.previewColors = {};
    Object.assign(config.previewColors, globalColors);
    if (globalColors.navColor) config.colors.navText = globalColors.navColor;
    if (globalColors.navScrollColor) config.colors.navScrollText = globalColors.navScrollColor;
    if (globalColors.titleColor) config.colors.primary = globalColors.titleColor;
  }

  writeJSON('config.json', config);
  res.redirect('/admin?tab=preview&message=Cambios guardados correctamente');
});

app.post('/admin/guest/add', isAdmin, (req, res) => {
  const guests = readJSON('guests.json');
  const { name, names, email, phone } = req.body;
  const maxId = guests.reduce((m, g) => Math.max(m, g.id), 0);

  guests.push({
    id: maxId + 1,
    name,
    names: names || name,
    email: email || '',
    phone: phone || '',
    status: 'pending',
    attendees: 0,
    intolerances: '',
    allergies: '',
    transportNeeded: false,
    songSuggestion: '',
    message: '',
    confirmedAt: null
  });

  writeJSON('guests.json', guests);
  res.redirect('/admin?tab=guests&message=Invitado añadido correctamente');
});

app.post('/admin/guest/edit/:id', isAdmin, (req, res) => {
  const guests = readJSON('guests.json');
  const idx = guests.findIndex(g => g.id === parseInt(req.params.id));
  if (idx === -1) return res.redirect('/admin?tab=guests&error=Invitado no encontrado');

  guests[idx] = { ...guests[idx], ...req.body, id: guests[idx].id };
  writeJSON('guests.json', guests);
  res.redirect('/admin?tab=guests&message=Invitado actualizado');
});

app.post('/admin/guest/delete/:id', isAdmin, (req, res) => {
  let guests = readJSON('guests.json');
  guests = guests.filter(g => g.id !== parseInt(req.params.id));
  writeJSON('guests.json', guests);
  res.redirect('/admin?tab=guests&message=Invitado eliminado');
});

app.post('/admin/password', isAdmin, (req, res) => {
  const users = readJSON('users.json');
  const { currentPassword, newPassword } = req.body;
  const user = users.find(u => u.username === req.session.user.username);

  if (!user || !bcrypt.compareSync(currentPassword, user.password)) {
    return res.redirect('/admin?tab=password&error=Contraseña actual incorrecta');
  }

  user.password = bcrypt.hashSync(newPassword, 10);
  writeJSON('users.json', users);
  res.redirect('/admin?tab=password&message=Contraseña actualizada correctamente');
});

app.get('/admin/export', isAdmin, (req, res) => {
  const guests = readJSON('guests.json');
  const config = readJSON('config.json');

  let csv = 'Nombre,Nombres invitados,Email,Teléfono,Estado,Asistentes,Intolerancias,Alergias,Transporte,Hotel,Canción sugerida,Mensaje,Fecha confirmación\n';
  for (const g of guests) {
    csv += `"${g.name}","${g.names}","${g.email}","${g.phone}","${g.status}",${g.attendees},"${g.intolerances}","${g.allergies}","${g.transportNeeded ? 'Sí' : 'No'}","${g.travelQuote ? g.travelQuote + ' días' : '-'}","${g.songSuggestion}","${g.message}","${g.confirmedAt || ''}"\n`;
  }

  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename=invitados.csv');
  res.send('\uFEFF' + csv);
});

// ─── Static pages ───
app.get('/robots.txt', (req, res) => {
  res.type('text/plain');
  res.send('User-agent: *\nDisallow: /\n');
});

app.get('/favicon.ico', (req, res) => {
  res.status(204).end();
});

// ─── 404 ───
app.use((req, res) => {
  res.status(404).render('404', { config: readJSON('config.json') || {} });
});

app.listen(PORT, () => {
  console.log(`Servidor de boda K&J en http://localhost:${PORT}`);
});

// ─── Error handler ───
app.use((err, req, res, next) => {
  if (err.code === 'LIMIT_FILE_SIZE') {
    return res.redirect('/admin?tab=files&error=El archivo es demasiado grande (máx 10MB)');
  }
  if (err.message && err.message.includes('Tipo de archivo')) {
    return res.redirect('/admin?tab=files&error=' + encodeURIComponent(err.message));
  }
  console.error(err.stack);
  res.status(500).send(isProduction ? 'Error del servidor' : err.message);
});
