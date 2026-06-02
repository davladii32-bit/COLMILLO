const express = require('express');
const sqlite3 = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'colmillo_secret_2026';

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const DB_PATH = process.env.DATABASE_PATH || './colmillo.db';
const db = new sqlite3(DB_PATH);

db.exec(`
  CREATE TABLE IF NOT EXISTS usuarios (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nombre TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    rol TEXT NOT NULL DEFAULT 'voluntario',
    activo INTEGER DEFAULT 1,
    creado_en DATETIME DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS categorias (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nombre TEXT UNIQUE NOT NULL,
    color TEXT DEFAULT '2d6a4f'
  );
  CREATE TABLE IF NOT EXISTS donantes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nombre TEXT NOT NULL,
    tipo TEXT DEFAULT 'empresa',
    contacto TEXT,
    telefono TEXT,
    email TEXT,
    notas TEXT,
    activo INTEGER DEFAULT 1,
    creado_en DATETIME DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS productos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    codigo TEXT UNIQUE NOT NULL,
    nombre TEXT NOT NULL,
    categoria_id INTEGER,
    unidad TEXT DEFAULT 'pza',
    stock REAL DEFAULT 0,
    stock_minimo REAL DEFAULT 5,
    precio_compra REAL DEFAULT 0,
    precio_venta REAL DEFAULT 0,
    fecha_caducidad DATE,
    activo INTEGER DEFAULT 1,
    creado_en DATETIME DEFAULT CURRENT_TIMESTAMP,
    actualizado_en DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (categoria_id) REFERENCES categorias(id)
  );
  CREATE TABLE IF NOT EXISTS entradas (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    folio TEXT UNIQUE NOT NULL,
    usuario_id INTEGER,
    donante_id INTEGER,
    notas TEXT,
    total_costo REAL DEFAULT 0,
    creado_en DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (usuario_id) REFERENCES usuarios(id),
    FOREIGN KEY (donante_id) REFERENCES donantes(id)
  );
  CREATE TABLE IF NOT EXISTS entrada_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    entrada_id INTEGER,
    producto_id INTEGER,
    cantidad REAL NOT NULL,
    precio_unitario REAL DEFAULT 0,
    subtotal REAL DEFAULT 0,
    FOREIGN KEY (entrada_id) REFERENCES entradas(id),
    FOREIGN KEY (producto_id) REFERENCES productos(id)
  );
  CREATE TABLE IF NOT EXISTS ventas (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    folio TEXT UNIQUE NOT NULL,
    usuario_id INTEGER,
    total REAL NOT NULL,
    descuento REAL DEFAULT 0,
    metodo_pago TEXT DEFAULT 'efectivo',
    notas TEXT,
    creado_en DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (usuario_id) REFERENCES usuarios(id)
  );
  CREATE TABLE IF NOT EXISTS venta_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    venta_id INTEGER,
    producto_id INTEGER,
    cantidad REAL NOT NULL,
    precio_unitario REAL NOT NULL,
    subtotal REAL NOT NULL,
    FOREIGN KEY (venta_id) REFERENCES ventas(id),
    FOREIGN KEY (producto_id) REFERENCES productos(id)
  );
  CREATE TABLE IF NOT EXISTS donaciones (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    folio TEXT UNIQUE NOT NULL,
    usuario_id INTEGER,
    beneficiario TEXT,
    notas TEXT,
    creado_en DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (usuario_id) REFERENCES usuarios(id)
  );
  CREATE TABLE IF NOT EXISTS donacion_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    donacion_id INTEGER,
    producto_id INTEGER,
    cantidad REAL NOT NULL,
    FOREIGN KEY (donacion_id) REFERENCES donaciones(id),
    FOREIGN KEY (producto_id) REFERENCES productos(id)
  );
  CREATE TABLE IF NOT EXISTS ajustes_stock (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    producto_id INTEGER,
    usuario_id INTEGER,
    tipo TEXT NOT NULL,
    cantidad REAL NOT NULL,
    stock_anterior REAL NOT NULL,
    stock_nuevo REAL NOT NULL,
    motivo TEXT,
    creado_en DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (producto_id) REFERENCES productos(id),
    FOREIGN KEY (usuario_id) REFERENCES usuarios(id)
  );
  CREATE TABLE IF NOT EXISTS log_actividad (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    usuario_id INTEGER,
    accion TEXT NOT NULL,
    detalle TEXT,
    creado_en DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (usuario_id) REFERENCES usuarios(id)
  );
  CREATE TABLE IF NOT EXISTS cortes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    usuario_id INTEGER,
    fecha_inicio DATETIME,
    total_ventas REAL DEFAULT 0,
    num_ventas INTEGER DEFAULT 0,
    efectivo REAL DEFAULT 0,
    tarjeta REAL DEFAULT 0,
    transferencia REAL DEFAULT 0,
    notas TEXT,
    creado_en DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (usuario_id) REFERENCES usuarios(id)
  );
`);

const catCount = db.prepare('SELECT COUNT(*) as n FROM categorias').get();
if (catCount.n === 0) {
  const cats = [['Lácteos','185fa5'],['Carnes','e63946'],['Granos y Cereales','f4a261'],['Frutas y Verduras','40916c'],['Enlatados','6c757d'],['Bebidas','2b5fad'],['Limpieza','9b59b6'],['Higiene Personal','e91e8c'],['General','2d6a4f']];
  cats.forEach(([nombre,color]) => db.prepare('INSERT INTO categorias (nombre, color) VALUES (?, ?)').run(nombre,color));
}
const adminExiste = db.prepare('SELECT id FROM usuarios WHERE rol = ?').get('admin');
if (!adminExiste) {
  const hash = bcrypt.hashSync('admin123', 10);
  db.prepare('INSERT INTO usuarios (nombre, email, password, rol) VALUES (?, ?, ?, ?)').run('Administrador','admin@colmillo.com',hash,'admin');
  console.log('✅ Admin creado: admin@colmillo.com / admin123');
}

function log(usuario_id, accion, detalle) {
  try { db.prepare('INSERT INTO log_actividad (usuario_id, accion, detalle) VALUES (?, ?, ?)').run(usuario_id, accion, detalle||''); } catch(e) {}
}
function authMiddleware(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Token requerido' });
  try { req.user = jwt.verify(token, JWT_SECRET); next(); }
  catch { res.status(401).json({ error: 'Token inválido' }); }
}
function soloAdmin(req, res, next) {
  if (req.user.rol !== 'admin') return res.status(403).json({ error: 'Solo el administrador puede hacer esto' });
  next();
}

// AUTH
app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body;
  const user = db.prepare('SELECT * FROM usuarios WHERE email = ? AND activo = 1').get(email);
  if (!user || !bcrypt.compareSync(password, user.password)) return res.status(401).json({ error: 'Credenciales incorrectas' });
  const token = jwt.sign({ id: user.id, nombre: user.nombre, rol: user.rol }, JWT_SECRET, { expiresIn: '12h' });
  log(user.id, 'LOGIN', 'Ingreso al sistema');
  res.json({ token, user: { id: user.id, nombre: user.nombre, rol: user.rol, email: user.email } });
});
app.patch('/api/auth/password', authMiddleware, (req, res) => {
  const { password_actual, password_nuevo } = req.body;
  const user = db.prepare('SELECT * FROM usuarios WHERE id = ?').get(req.user.id);
  if (!bcrypt.compareSync(password_actual, user.password)) return res.status(400).json({ error: 'Contraseña actual incorrecta' });
  db.prepare('UPDATE usuarios SET password = ? WHERE id = ?').run(bcrypt.hashSync(password_nuevo, 10), req.user.id);
  log(req.user.id, 'CAMBIO_PASSWORD', 'Cambió su contraseña');
  res.json({ mensaje: 'Contraseña actualizada' });
});

// USUARIOS
app.get('/api/usuarios', authMiddleware, soloAdmin, (req, res) => res.json(db.prepare('SELECT id, nombre, email, rol, activo, creado_en FROM usuarios').all()));
app.post('/api/usuarios', authMiddleware, soloAdmin, (req, res) => {
  const { nombre, email, password, rol } = req.body;
  try {
    const result = db.prepare('INSERT INTO usuarios (nombre, email, password, rol) VALUES (?, ?, ?, ?)').run(nombre, email, bcrypt.hashSync(password, 10), rol||'voluntario');
    log(req.user.id, 'CREAR_USUARIO', `Creó usuario: ${nombre}`);
    res.json({ id: result.lastInsertRowid, mensaje: 'Usuario creado' });
  } catch { res.status(400).json({ error: 'Email ya existe' }); }
});
app.patch('/api/usuarios/:id/toggle', authMiddleware, soloAdmin, (req, res) => {
  const user = db.prepare('SELECT * FROM usuarios WHERE id = ?').get(req.params.id);
  if (!user) return res.status(404).json({ error: 'No encontrado' });
  if (user.rol === 'admin') return res.status(400).json({ error: 'No puedes desactivar al admin' });
  db.prepare('UPDATE usuarios SET activo = ? WHERE id = ?').run(user.activo ? 0 : 1, req.params.id);
  log(req.user.id, 'TOGGLE_USUARIO', `${user.activo?'Desactivó':'Activó'} a ${user.nombre}`);
  res.json({ mensaje: `Usuario ${user.activo?'desactivado':'activado'}` });
});

// CATEGORÍAS
app.get('/api/categorias', authMiddleware, (req, res) => res.json(db.prepare('SELECT * FROM categorias ORDER BY nombre').all()));
app.post('/api/categorias', authMiddleware, soloAdmin, (req, res) => {
  const { nombre, color } = req.body;
  try { const r = db.prepare('INSERT INTO categorias (nombre, color) VALUES (?, ?)').run(nombre, color||'2d6a4f'); res.json({ id: r.lastInsertRowid, mensaje: 'Categoría creada' }); }
  catch { res.status(400).json({ error: 'Ya existe' }); }
});

// DONANTES
app.get('/api/donantes', authMiddleware, (req, res) => {
  res.json(db.prepare(`SELECT d.*, COUNT(e.id) as num_entradas, COALESCE(SUM(e.total_costo),0) as total_donado, MAX(e.creado_en) as ultima_entrada FROM donantes d LEFT JOIN entradas e ON e.donante_id = d.id WHERE d.activo = 1 GROUP BY d.id ORDER BY d.nombre`).all());
});
app.post('/api/donantes', authMiddleware, (req, res) => {
  const { nombre, tipo, contacto, telefono, email, notas } = req.body;
  try {
    const r = db.prepare('INSERT INTO donantes (nombre, tipo, contacto, telefono, email, notas) VALUES (?, ?, ?, ?, ?, ?)').run(nombre, tipo||'empresa', contacto||'', telefono||'', email||'', notas||'');
    log(req.user.id, 'CREAR_DONANTE', `Creó donante: ${nombre}`);
    res.json({ id: r.lastInsertRowid, mensaje: 'Donante creado' });
  } catch(e) { res.status(400).json({ error: e.message }); }
});
app.put('/api/donantes/:id', authMiddleware, (req, res) => {
  const { nombre, tipo, contacto, telefono, email, notas } = req.body;
  db.prepare('UPDATE donantes SET nombre=?, tipo=?, contacto=?, telefono=?, email=?, notas=? WHERE id=?').run(nombre, tipo, contacto||'', telefono||'', email||'', notas||'', req.params.id);
  res.json({ mensaje: 'Donante actualizado' });
});
app.delete('/api/donantes/:id', authMiddleware, soloAdmin, (req, res) => { db.prepare('UPDATE donantes SET activo = 0 WHERE id = ?').run(req.params.id); res.json({ mensaje: 'Donante eliminado' }); });

// PRODUCTOS
app.get('/api/productos', authMiddleware, (req, res) => {
  const { buscar, categoria_id, caducidad, bajo_stock } = req.query;
  let query = `SELECT p.*, c.nombre as categoria_nombre, c.color as categoria_color,
    CASE WHEN p.fecha_caducidad IS NOT NULL AND date(p.fecha_caducidad) < date('now') THEN 'caducado'
         WHEN p.fecha_caducidad IS NOT NULL AND julianday(p.fecha_caducidad)-julianday('now') <= 3 THEN 'critico'
         WHEN p.fecha_caducidad IS NOT NULL AND julianday(p.fecha_caducidad)-julianday('now') <= 7 THEN 'proximo'
         ELSE 'ok' END as estado_caducidad,
    CASE WHEN p.fecha_caducidad IS NOT NULL THEN CAST(julianday(p.fecha_caducidad)-julianday('now') AS INTEGER) ELSE NULL END as dias_caducidad
    FROM productos p LEFT JOIN categorias c ON p.categoria_id = c.id WHERE p.activo = 1`;
  const params = [];
  if (buscar) { query += ' AND (p.nombre LIKE ? OR p.codigo LIKE ?)'; params.push(`%${buscar}%`,`%${buscar}%`); }
  if (categoria_id) { query += ' AND p.categoria_id = ?'; params.push(categoria_id); }
  if (caducidad === 'critico') query += ` AND p.fecha_caducidad IS NOT NULL AND julianday(p.fecha_caducidad)-julianday('now') <= 3`;
  if (caducidad === 'proximo') query += ` AND p.fecha_caducidad IS NOT NULL AND julianday(p.fecha_caducidad)-julianday('now') <= 7`;
  if (caducidad === 'caducado') query += ` AND p.fecha_caducidad IS NOT NULL AND date(p.fecha_caducidad) < date('now')`;
  if (bajo_stock === '1') query += ' AND p.stock <= p.stock_minimo';
  query += ' ORDER BY p.fecha_caducidad ASC, p.nombre ASC';
  res.json(db.prepare(query).all(...params));
});
app.get('/api/productos/:id/movimientos', authMiddleware, (req, res) => {
  const id = req.params.id;
  const movimientos = db.prepare(`
    SELECT 'entrada' as tipo, ei.cantidad, ei.precio_unitario, e.creado_en, e.folio, u.nombre as usuario, e.notas FROM entrada_items ei JOIN entradas e ON ei.entrada_id=e.id LEFT JOIN usuarios u ON e.usuario_id=u.id WHERE ei.producto_id=?
    UNION ALL SELECT 'venta', vi.cantidad, vi.precio_unitario, v.creado_en, v.folio, u.nombre, v.notas FROM venta_items vi JOIN ventas v ON vi.venta_id=v.id LEFT JOIN usuarios u ON v.usuario_id=u.id WHERE vi.producto_id=?
    UNION ALL SELECT 'donacion', di.cantidad, 0, d.creado_en, d.folio, u.nombre, d.notas FROM donacion_items di JOIN donaciones d ON di.donacion_id=d.id LEFT JOIN usuarios u ON d.usuario_id=u.id WHERE di.producto_id=?
    UNION ALL SELECT tipo, cantidad, 0, creado_en, 'AJUSTE', u.nombre, motivo FROM ajustes_stock a LEFT JOIN usuarios u ON a.usuario_id=u.id WHERE a.producto_id=?
    ORDER BY creado_en DESC LIMIT 50`).all(id,id,id,id);
  res.json(movimientos);
});
app.post('/api/productos', authMiddleware, (req, res) => {
  const { codigo, nombre, categoria_id, unidad, stock, stock_minimo, precio_compra, precio_venta, fecha_caducidad } = req.body;
  try {
    const r = db.prepare('INSERT INTO productos (codigo, nombre, categoria_id, unidad, stock, stock_minimo, precio_compra, precio_venta, fecha_caducidad) VALUES (?,?,?,?,?,?,?,?,?)').run(codigo,nombre,categoria_id||null,unidad||'pza',stock||0,stock_minimo||5,precio_compra||0,precio_venta||0,fecha_caducidad||null);
    log(req.user.id,'CREAR_PRODUCTO',`Creó producto: ${nombre}`);
    res.json({ id: r.lastInsertRowid, mensaje: 'Producto creado' });
  } catch { res.status(400).json({ error: 'Código ya existe' }); }
});
app.put('/api/productos/:id', authMiddleware, (req, res) => {
  const { nombre, categoria_id, unidad, stock_minimo, precio_compra, precio_venta, fecha_caducidad } = req.body;
  db.prepare('UPDATE productos SET nombre=?,categoria_id=?,unidad=?,stock_minimo=?,precio_compra=?,precio_venta=?,fecha_caducidad=?,actualizado_en=CURRENT_TIMESTAMP WHERE id=?').run(nombre,categoria_id||null,unidad,stock_minimo,precio_compra,precio_venta,fecha_caducidad||null,req.params.id);
  res.json({ mensaje: 'Producto actualizado' });
});
app.patch('/api/productos/:id/ajuste', authMiddleware, (req, res) => {
  const { tipo, cantidad, motivo } = req.body;
  const prod = db.prepare('SELECT * FROM productos WHERE id = ?').get(req.params.id);
  if (!prod) return res.status(404).json({ error: 'No encontrado' });
  const stock_nuevo = tipo === 'entrada' ? prod.stock + cantidad : prod.stock - cantidad;
  if (stock_nuevo < 0) return res.status(400).json({ error: 'Stock insuficiente' });
  db.prepare('UPDATE productos SET stock = ?, actualizado_en = CURRENT_TIMESTAMP WHERE id = ?').run(stock_nuevo, req.params.id);
  db.prepare('INSERT INTO ajustes_stock (producto_id, usuario_id, tipo, cantidad, stock_anterior, stock_nuevo, motivo) VALUES (?,?,?,?,?,?,?)').run(req.params.id,req.user.id,tipo,cantidad,prod.stock,stock_nuevo,motivo||'');
  log(req.user.id,'AJUSTE_STOCK',`${tipo} ${cantidad} en ${prod.nombre}. Motivo: ${motivo}`);
  res.json({ mensaje: 'Stock ajustado', stock_nuevo });
});
app.delete('/api/productos/:id', authMiddleware, soloAdmin, (req, res) => { db.prepare('UPDATE productos SET activo = 0 WHERE id = ?').run(req.params.id); res.json({ mensaje: 'Eliminado' }); });

// ENTRADAS
app.post('/api/entradas', authMiddleware, (req, res) => {
  const { items, notas, donante_id } = req.body;
  if (!items?.length) return res.status(400).json({ error: 'Sin productos' });
  const folio = 'E' + Date.now();
  const tx = db.transaction(() => {
    let total_costo = 0;
    const entrada = db.prepare('INSERT INTO entradas (folio, usuario_id, donante_id, notas, total_costo) VALUES (?,?,?,?,?)').run(folio,req.user.id,donante_id||null,notas||'',0);
    for (const item of items) {
      const prod = db.prepare('SELECT * FROM productos WHERE id = ? AND activo = 1').get(item.producto_id);
      if (!prod) throw new Error('Producto no encontrado');
      const subtotal = item.cantidad * (item.precio_unitario||0);
      total_costo += subtotal;
      db.prepare('INSERT INTO entrada_items (entrada_id, producto_id, cantidad, precio_unitario, subtotal) VALUES (?,?,?,?,?)').run(entrada.lastInsertRowid,item.producto_id,item.cantidad,item.precio_unitario||0,subtotal);
      db.prepare('UPDATE productos SET stock = stock + ?, actualizado_en = CURRENT_TIMESTAMP WHERE id = ?').run(item.cantidad, item.producto_id);
    }
    db.prepare('UPDATE entradas SET total_costo = ? WHERE id = ?').run(total_costo, entrada.lastInsertRowid);
    return { id: entrada.lastInsertRowid, folio, total_costo };
  });
  try { const r = tx(); log(req.user.id,'ENTRADA',`Entrada ${folio} con ${items.length} productos`); res.json(r); }
  catch(e) { res.status(400).json({ error: e.message }); }
});
app.get('/api/entradas', authMiddleware, (req, res) => res.json(db.prepare('SELECT e.*, u.nombre as usuario, d.nombre as donante FROM entradas e LEFT JOIN usuarios u ON e.usuario_id=u.id LEFT JOIN donantes d ON e.donante_id=d.id ORDER BY e.creado_en DESC LIMIT 100').all()));
app.get('/api/entradas/:id', authMiddleware, (req, res) => {
  const entrada = db.prepare('SELECT e.*, u.nombre as usuario, d.nombre as donante FROM entradas e LEFT JOIN usuarios u ON e.usuario_id=u.id LEFT JOIN donantes d ON e.donante_id=d.id WHERE e.id=?').get(req.params.id);
  if (!entrada) return res.status(404).json({ error: 'No encontrada' });
  const items = db.prepare('SELECT ei.*, p.nombre, p.codigo, p.unidad FROM entrada_items ei LEFT JOIN productos p ON ei.producto_id=p.id WHERE ei.entrada_id=?').all(req.params.id);
  res.json({ ...entrada, items });
});

// VENTAS
app.post('/api/ventas', authMiddleware, (req, res) => {
  const { items, metodo_pago, descuento, notas } = req.body;
  if (!items?.length) return res.status(400).json({ error: 'Sin productos' });
  const folio = 'V' + Date.now();
  let total = 0;
  const tx = db.transaction(() => {
    for (const item of items) {
      const prod = db.prepare('SELECT * FROM productos WHERE id = ? AND activo = 1').get(item.producto_id);
      if (!prod) throw new Error('Producto no encontrado');
      if (prod.stock < item.cantidad) throw new Error(`Stock insuficiente: ${prod.nombre}`);
      total += prod.precio_venta * item.cantidad;
    }
    total -= (descuento||0);
    const venta = db.prepare('INSERT INTO ventas (folio, usuario_id, total, descuento, metodo_pago, notas) VALUES (?,?,?,?,?,?)').run(folio,req.user.id,total,descuento||0,metodo_pago||'efectivo',notas||'');
    for (const item of items) {
      const prod = db.prepare('SELECT * FROM productos WHERE id = ?').get(item.producto_id);
      db.prepare('INSERT INTO venta_items (venta_id, producto_id, cantidad, precio_unitario, subtotal) VALUES (?,?,?,?,?)').run(venta.lastInsertRowid,item.producto_id,item.cantidad,prod.precio_venta,prod.precio_venta*item.cantidad);
      db.prepare('UPDATE productos SET stock = stock - ?, actualizado_en = CURRENT_TIMESTAMP WHERE id = ?').run(item.cantidad, item.producto_id);
    }
    return venta.lastInsertRowid;
  });
  try { const id = tx(); log(req.user.id,'VENTA',`Venta ${folio} $${total.toFixed(2)}`); res.json({ folio, total, id, mensaje: 'Venta registrada' }); }
  catch(e) { res.status(400).json({ error: e.message }); }
});
app.get('/api/ventas', authMiddleware, (req, res) => {
  const { desde, hasta } = req.query;
  let query = 'SELECT v.*, u.nombre as usuario FROM ventas v LEFT JOIN usuarios u ON v.usuario_id=u.id WHERE 1=1';
  const params = [];
  if (desde) { query += ' AND v.creado_en >= ?'; params.push(desde); }
  if (hasta) { query += ' AND v.creado_en <= ?'; params.push(hasta); }
  query += ' ORDER BY v.creado_en DESC LIMIT 200';
  res.json(db.prepare(query).all(...params));
});
app.get('/api/ventas/:id', authMiddleware, (req, res) => {
  const venta = db.prepare('SELECT v.*, u.nombre as usuario FROM ventas v LEFT JOIN usuarios u ON v.usuario_id=u.id WHERE v.id=?').get(req.params.id);
  if (!venta) return res.status(404).json({ error: 'No encontrada' });
  const items = db.prepare('SELECT vi.*, p.nombre, p.codigo, p.unidad FROM venta_items vi LEFT JOIN productos p ON vi.producto_id=p.id WHERE vi.venta_id=?').all(req.params.id);
  res.json({ ...venta, items });
});

// DONACIONES
app.post('/api/donaciones', authMiddleware, (req, res) => {
  const { items, beneficiario, notas } = req.body;
  if (!items?.length) return res.status(400).json({ error: 'Sin productos' });
  const folio = 'D' + Date.now();
  const tx = db.transaction(() => {
    const don = db.prepare('INSERT INTO donaciones (folio, usuario_id, beneficiario, notas) VALUES (?,?,?,?)').run(folio,req.user.id,beneficiario||'',notas||'');
    for (const item of items) {
      const prod = db.prepare('SELECT * FROM productos WHERE id = ? AND activo = 1').get(item.producto_id);
      if (!prod) throw new Error('Producto no encontrado');
      if (prod.stock < item.cantidad) throw new Error(`Stock insuficiente: ${prod.nombre}`);
      db.prepare('INSERT INTO donacion_items (donacion_id, producto_id, cantidad) VALUES (?,?,?)').run(don.lastInsertRowid,item.producto_id,item.cantidad);
      db.prepare('UPDATE productos SET stock = stock - ?, actualizado_en = CURRENT_TIMESTAMP WHERE id = ?').run(item.cantidad, item.producto_id);
    }
    return don.lastInsertRowid;
  });
  try { const id = tx(); log(req.user.id,'DONACION',`Donación ${folio} para: ${beneficiario||'sin especificar'}`); res.json({ folio, id, mensaje: 'Donación registrada' }); }
  catch(e) { res.status(400).json({ error: e.message }); }
});
app.get('/api/donaciones', authMiddleware, (req, res) => res.json(db.prepare('SELECT d.*, u.nombre as usuario FROM donaciones d LEFT JOIN usuarios u ON d.usuario_id=u.id ORDER BY d.creado_en DESC LIMIT 100').all()));
app.get('/api/donaciones/:id', authMiddleware, (req, res) => {
  const don = db.prepare('SELECT d.*, u.nombre as usuario FROM donaciones d LEFT JOIN usuarios u ON d.usuario_id=u.id WHERE d.id=?').get(req.params.id);
  if (!don) return res.status(404).json({ error: 'No encontrada' });
  const items = db.prepare('SELECT di.*, p.nombre, p.unidad FROM donacion_items di LEFT JOIN productos p ON di.producto_id=p.id WHERE di.donacion_id=?').all(req.params.id);
  res.json({ ...don, items });
});

// CORTE
app.post('/api/cortes', authMiddleware, (req, res) => {
  const { fecha_inicio, notas } = req.body;
  const desde = fecha_inicio || new Date().toISOString().split('T')[0] + 'T00:00:00.000Z';
  const ventas = db.prepare('SELECT * FROM ventas WHERE creado_en >= ?').all(desde);
  const total = ventas.reduce((s,v) => s+v.total, 0);
  const efectivo = ventas.filter(v=>v.metodo_pago==='efectivo').reduce((s,v)=>s+v.total,0);
  const tarjeta = ventas.filter(v=>v.metodo_pago==='tarjeta').reduce((s,v)=>s+v.total,0);
  const transferencia = ventas.filter(v=>v.metodo_pago==='transferencia').reduce((s,v)=>s+v.total,0);
  const r = db.prepare('INSERT INTO cortes (usuario_id, fecha_inicio, total_ventas, num_ventas, efectivo, tarjeta, transferencia, notas) VALUES (?,?,?,?,?,?,?,?)').run(req.user.id,desde,total,ventas.length,efectivo,tarjeta,transferencia,notas||'');
  log(req.user.id,'CORTE',`Corte $${total.toFixed(2)} en ${ventas.length} ventas`);
  res.json({ id: r.lastInsertRowid, total_ventas: total, num_ventas: ventas.length, efectivo, tarjeta, transferencia });
});
app.get('/api/cortes', authMiddleware, (req, res) => res.json(db.prepare('SELECT c.*, u.nombre as usuario FROM cortes c LEFT JOIN usuarios u ON c.usuario_id=u.id ORDER BY c.creado_en DESC LIMIT 50').all()));

// DASHBOARD
app.get('/api/dashboard', authMiddleware, (req, res) => {
  const hoy = new Date().toISOString().split('T')[0];
  const total_productos = db.prepare('SELECT COUNT(*) as n FROM productos WHERE activo = 1').get();
  const bajo_stock = db.prepare('SELECT COUNT(*) as n FROM productos WHERE activo = 1 AND stock <= stock_minimo').get();
  const ventas_hoy = db.prepare(`SELECT COUNT(*) as num, COALESCE(SUM(total),0) as total FROM ventas WHERE date(creado_en)=?`).get(hoy);
  const entradas_hoy = db.prepare(`SELECT COUNT(*) as num FROM entradas WHERE date(creado_en)=?`).get(hoy);
  const donaciones_hoy = db.prepare(`SELECT COUNT(*) as num FROM donaciones WHERE date(creado_en)=?`).get(hoy);
  const caducados = db.prepare(`SELECT p.*, p.unidad, c.nombre as categoria_nombre FROM productos p LEFT JOIN categorias c ON p.categoria_id=c.id WHERE p.activo=1 AND p.fecha_caducidad IS NOT NULL AND date(p.fecha_caducidad)<date('now') ORDER BY p.fecha_caducidad ASC`).all();
  const criticos = db.prepare(`SELECT p.*, p.unidad, c.nombre as categoria_nombre, CAST(julianday(p.fecha_caducidad)-julianday('now') AS INTEGER) as dias FROM productos p LEFT JOIN categorias c ON p.categoria_id=c.id WHERE p.activo=1 AND p.fecha_caducidad IS NOT NULL AND julianday(p.fecha_caducidad)-julianday('now') BETWEEN 0 AND 3 ORDER BY p.fecha_caducidad ASC`).all();
  const proximos = db.prepare(`SELECT p.*, p.unidad, c.nombre as categoria_nombre, CAST(julianday(p.fecha_caducidad)-julianday('now') AS INTEGER) as dias FROM productos p LEFT JOIN categorias c ON p.categoria_id=c.id WHERE p.activo=1 AND p.fecha_caducidad IS NOT NULL AND julianday(p.fecha_caducidad)-julianday('now') BETWEEN 4 AND 7 ORDER BY p.fecha_caducidad ASC`).all();
  const ultimas_ventas = db.prepare('SELECT v.folio, v.total, v.metodo_pago, v.creado_en, u.nombre as usuario FROM ventas v LEFT JOIN usuarios u ON v.usuario_id=u.id ORDER BY v.creado_en DESC LIMIT 5').all();
  res.json({ total_productos, bajo_stock, ventas_hoy, entradas_hoy, donaciones_hoy, caducados, criticos, proximos, ultimas_ventas });
});

// REPORTES
app.get('/api/reportes/mensual', authMiddleware, soloAdmin, (req, res) => {
  const m = req.query.mes || (new Date().getMonth()+1);
  const a = req.query.anio || new Date().getFullYear();
  const desde = `${a}-${String(m).padStart(2,'0')}-01`;
  const hasta = `${a}-${String(m).padStart(2,'0')}-31`;
  const ventas = db.prepare(`SELECT COALESCE(SUM(total),0) as total, COUNT(*) as num FROM ventas WHERE date(creado_en) BETWEEN ? AND ?`).get(desde,hasta);
  const entradas = db.prepare(`SELECT COALESCE(SUM(total_costo),0) as total, COUNT(*) as num FROM entradas WHERE date(creado_en) BETWEEN ? AND ?`).get(desde,hasta);
  const donaciones = db.prepare(`SELECT COUNT(*) as num FROM donaciones WHERE date(creado_en) BETWEEN ? AND ?`).get(desde,hasta);
  const top_productos = db.prepare(`SELECT p.nombre, SUM(vi.cantidad) as total_vendido, SUM(vi.subtotal) as total_ingresos FROM venta_items vi JOIN ventas v ON vi.venta_id=v.id JOIN productos p ON vi.producto_id=p.id WHERE date(v.creado_en) BETWEEN ? AND ? GROUP BY vi.producto_id ORDER BY total_vendido DESC LIMIT 10`).all(desde,hasta);
  const por_categoria = db.prepare(`SELECT c.nombre as categoria, SUM(vi.subtotal) as total FROM venta_items vi JOIN ventas v ON vi.venta_id=v.id JOIN productos p ON vi.producto_id=p.id LEFT JOIN categorias c ON p.categoria_id=c.id WHERE date(v.creado_en) BETWEEN ? AND ? GROUP BY p.categoria_id ORDER BY total DESC`).all(desde,hasta);
  res.json({ mes: m, anio: a, ventas, entradas, donaciones, top_productos, por_categoria });
});

// LOG
app.get('/api/log', authMiddleware, soloAdmin, (req, res) => res.json(db.prepare('SELECT l.*, u.nombre as usuario FROM log_actividad l LEFT JOIN usuarios u ON l.usuario_id=u.id ORDER BY l.creado_en DESC LIMIT 100').all()));

// EXPORTAR
app.get('/api/exportar/inventario', authMiddleware, soloAdmin, (req, res) => {
  const prods = db.prepare('SELECT p.codigo, p.nombre, c.nombre as categoria, p.unidad, p.stock, p.stock_minimo, p.precio_compra, p.precio_venta, p.fecha_caducidad FROM productos p LEFT JOIN categorias c ON p.categoria_id=c.id WHERE p.activo=1 ORDER BY p.fecha_caducidad ASC, p.nombre ASC').all();
  let csv = 'Código,Nombre,Categoría,Unidad,Stock,Stock Mínimo,Precio Compra,Precio Venta,Fecha Caducidad\n';
  prods.forEach(p => { csv += `"${p.codigo}","${p.nombre}","${p.categoria||''}","${p.unidad}","${p.stock}","${p.stock_minimo}","${p.precio_compra}","${p.precio_venta}","${p.fecha_caducidad||''}"\n`; });
  res.setHeader('Content-Type','text/csv; charset=utf-8'); res.setHeader('Content-Disposition',`attachment; filename="inventario_${new Date().toISOString().split('T')[0]}.csv"`); res.send('\uFEFF'+csv);
});
app.get('/api/exportar/ventas', authMiddleware, soloAdmin, (req, res) => {
  const { desde, hasta } = req.query;
  let query = 'SELECT v.folio, v.creado_en, u.nombre as usuario, v.metodo_pago, v.descuento, v.total FROM ventas v LEFT JOIN usuarios u ON v.usuario_id=u.id WHERE 1=1';
  const params = [];
  if (desde) { query += ' AND v.creado_en >= ?'; params.push(desde); }
  if (hasta) { query += ' AND v.creado_en <= ?'; params.push(hasta); }
  const ventas = db.prepare(query+' ORDER BY v.creado_en DESC').all(...params);
  let csv = 'Folio,Fecha,Usuario,Método Pago,Descuento,Total\n';
  ventas.forEach(v => { csv += `"${v.folio}","${v.creado_en}","${v.usuario||''}","${v.metodo_pago}","${v.descuento}","${v.total}"\n`; });
  res.setHeader('Content-Type','text/csv; charset=utf-8'); res.setHeader('Content-Disposition',`attachment; filename="ventas_${new Date().toISOString().split('T')[0]}.csv"`); res.send('\uFEFF'+csv);
});
app.get('/api/exportar/donaciones', authMiddleware, soloAdmin, (req, res) => {
  const dons = db.prepare('SELECT d.folio, d.creado_en, u.nombre as usuario, d.beneficiario, d.notas FROM donaciones d LEFT JOIN usuarios u ON d.usuario_id=u.id ORDER BY d.creado_en DESC').all();
  let csv = 'Folio,Fecha,Usuario,Beneficiario,Notas\n';
  dons.forEach(d => { csv += `"${d.folio}","${d.creado_en}","${d.usuario||''}","${d.beneficiario||''}","${d.notas||''}"\n`; });
  res.setHeader('Content-Type','text/csv; charset=utf-8'); res.setHeader('Content-Disposition',`attachment; filename="donaciones_${new Date().toISOString().split('T')[0]}.csv"`); res.send('\uFEFF'+csv);
});
app.get('/api/exportar/donantes', authMiddleware, soloAdmin, (req, res) => {
  const donantes = db.prepare('SELECT nombre, tipo, contacto, telefono, email, notas, creado_en FROM donantes WHERE activo=1 ORDER BY nombre').all();
  let csv = 'Nombre,Tipo,Contacto,Teléfono,Email,Notas,Registro\n';
  donantes.forEach(d => { csv += `"${d.nombre}","${d.tipo}","${d.contacto||''}","${d.telefono||''}","${d.email||''}","${d.notas||''}","${d.creado_en}"\n`; });
  res.setHeader('Content-Type','text/csv; charset=utf-8'); res.setHeader('Content-Disposition',`attachment; filename="donantes_${new Date().toISOString().split('T')[0]}.csv"`); res.send('\uFEFF'+csv);
});
app.get('/api/exportar/caducados', authMiddleware, soloAdmin, (req, res) => {
  const prods = db.prepare(`SELECT p.codigo, p.nombre, c.nombre as categoria, p.unidad, p.stock, p.fecha_caducidad, CAST(julianday('now')-julianday(p.fecha_caducidad) AS INTEGER) as dias_vencido FROM productos p LEFT JOIN categorias c ON p.categoria_id=c.id WHERE p.activo=1 AND p.fecha_caducidad IS NOT NULL AND date(p.fecha_caducidad)<date('now') ORDER BY p.fecha_caducidad ASC`).all();
  let csv = 'Código,Nombre,Categoría,Unidad,Stock,Fecha Caducidad,Días Vencido\n';
  prods.forEach(p => { csv += `"${p.codigo}","${p.nombre}","${p.categoria||''}","${p.unidad}","${p.stock}","${p.fecha_caducidad}","${p.dias_vencido}"\n`; });
  res.setHeader('Content-Type','text/csv; charset=utf-8'); res.setHeader('Content-Disposition',`attachment; filename="caducados_${new Date().toISOString().split('T')[0]}.csv"`); res.send('\uFEFF'+csv);
});
app.get('/api/backup', authMiddleware, soloAdmin, (req, res) => {
  try { res.setHeader('Content-Type','application/octet-stream'); res.setHeader('Content-Disposition',`attachment; filename="colmillo_backup_${new Date().toISOString().split('T')[0]}.db"`); res.send(fs.readFileSync(DB_PATH)); }
  catch(e) { res.status(500).json({ error: 'Error al generar backup' }); }
});

app.listen(PORT, () => console.log(`✅ Colmillo corriendo en puerto ${PORT}`));

