const express = require('express');
const cors = require('cors');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const { storage } = require('./cloudinary');
const verificarToken = require('./middleware/auth');
const verificarAdmin = require('./middleware/verificarAdmin');
require('dotenv').config();

const pool = require('./db');

const app = express();
app.use(cors());
app.use(express.json());

app.use('/uploads', express.static('uploads'));

const upload = multer({ storage });

// ───────── REGISTRO ─────────
app.post('/api/register', async (req, res) => {
    try {
        const { nombre_usuario, contrasena } = req.body;

        if (!nombre_usuario || !contrasena) {
            return res.status(400).json({ error: 'Falta usuario o contraseña' });
        }

        // Revisar si el usuario ya existe
        const existe = await pool.query(
            'SELECT id FROM usuarios WHERE nombre_usuario = $1',
            [nombre_usuario]
        );
        if (existe.rows.length > 0) {
            return res.status(409).json({ error: 'Ese nombre de usuario ya existe' });
        }

        // Encriptar contraseña
        const hash = await bcrypt.hash(contrasena, 10);

        // Guardar usuario
        const nuevo = await pool.query(
            'INSERT INTO usuarios (nombre_usuario, contrasena_hash) VALUES ($1, $2) RETURNING id, nombre_usuario',
            [nombre_usuario, hash]
        );

        res.status(201).json({ usuario: nuevo.rows[0] });

    } catch (err) {
        console.error('Error en /api/register:', err);
        res.status(500).json({ error: 'Error en el servidor' });
    }
});

// ───────── LOGIN ─────────
app.post('/api/login', async (req, res) => {
    try {
        const { nombre_usuario, contrasena } = req.body;

        if (!nombre_usuario || !contrasena) {
            return res.status(400).json({ error: 'Falta usuario o contraseña' });
        }

        const resultado = await pool.query(
            'SELECT * FROM usuarios WHERE nombre_usuario = $1',
            [nombre_usuario]
        );
        const usuario = resultado.rows[0];

        if (!usuario) {
            return res.status(401).json({ error: 'Usuario o contraseña incorrectos' });
        }

        const coincide = await bcrypt.compare(contrasena, usuario.contrasena_hash);
        if (!coincide) {
            return res.status(401).json({ error: 'Usuario o contraseña incorrectos' });
        }

        const token = jwt.sign(
            { id: usuario.id, nombre_usuario: usuario.nombre_usuario, es_admin: usuario.es_admin },
            process.env.JWT_SECRET,
            { expiresIn: '7d' }
        );

        res.json({
            token,
            usuario: { id: usuario.id, nombre_usuario: usuario.nombre_usuario, es_admin: usuario.es_admin },
        });

    } catch (err) {
        console.error('Error en /api/login:', err);
        res.status(500).json({ error: 'Error en el servidor' });
    }
});

// ───────── REGISTRAR CLAN (protegido) ─────────
app.post('/api/clanes', verificarToken, upload.single('logo'), async (req, res) => {
    try {
        const {
            nombre_clan, tag_clan, nombre_lider, telefono_lider,
            nombre_colider1, telefono_colider1, terminos_aceptados
        } = req.body;

        if (!nombre_clan || !tag_clan || !nombre_lider || !telefono_lider) {
            return res.status(400).json({ error: 'Faltan campos obligatorios' });
        }

        if (terminos_aceptados !== 'true') {
            return res.status(400).json({ error: 'Debes aceptar los Términos y Condiciones' });
        }

        const logoUrl = req.file ? req.file.path : null;

        const year = new Date().getFullYear();
        const countResult = await pool.query('SELECT COUNT(*) FROM clanes');
        const siguiente = parseInt(countResult.rows[0].count) + 1;
        const codigoClan = `${year}${String(siguiente).padStart(3, '0')}`;

        const nuevo = await pool.query(
            `INSERT INTO clanes
            (usuario_id, codigo_clan, nombre_clan, tag_clan, logo_url, nombre_lider, telefono_lider, nombre_colider1, telefono_colider1, terminos_aceptados)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
            RETURNING *`,
            [req.usuario.id, codigoClan, nombre_clan, tag_clan, logoUrl, nombre_lider, telefono_lider, nombre_colider1 || null, telefono_colider1 || null, true]
        );

        res.status(201).json({ clan: nuevo.rows[0] });

    } catch (err) {
        console.error('Error en /api/clanes:', err);
        res.status(500).json({ error: 'Error en el servidor' });
    }
});

// ───────── LISTAR CLANES (pública) ─────────
app.get('/api/clanes', async (req, res) => {
    try {
        const resultado = await pool.query(`
            SELECT
                c.id, c.codigo_clan, c.nombre_clan, c.tag_clan, c.logo_url, c.creado_en,
                COALESCE(SUM(m.oro), 0)::int AS oro,
                COALESCE(SUM(m.plata), 0)::int AS plata,
                COALESCE(SUM(m.bronce), 0)::int AS bronce
            FROM clanes c
            LEFT JOIN medallas m ON m.clan_id = c.id
            GROUP BY c.id
            ORDER BY c.creado_en DESC
        `);
        res.json({ clanes: resultado.rows });
    } catch (err) {
        console.error('Error en GET /api/clanes:', err);
        res.status(500).json({ error: 'Error en el servidor' });
    }
});

// ───────── DETALLE DE UN CLAN (pública, con medallas por sala) ─────────
app.get('/api/clanes/:id', async (req, res) => {
    try {
        const { id } = req.params;

        const clanResult = await pool.query(
            'SELECT id, codigo_clan, nombre_clan, tag_clan, logo_url, creado_en FROM clanes WHERE id = $1',
            [id]
        );
        if (clanResult.rows.length === 0) {
            return res.status(404).json({ error: 'Clan no encontrado' });
        }

        const medallasResult = await pool.query(
            'SELECT sala, oro, plata, bronce FROM medallas WHERE clan_id = $1',
            [id]
        );

        res.json({ clan: clanResult.rows[0], medallas: medallasResult.rows });

    } catch (err) {
        console.error('Error en GET /api/clanes/:id:', err);
        res.status(500).json({ error: 'Error en el servidor' });
    }
});

// ───────── MI CLAN (del usuario autenticado) ─────────
app.get('/api/mi-clan', verificarToken, async (req, res) => {
    try {
        const resultado = await pool.query(
            `SELECT c.id, c.codigo_clan, c.nombre_clan, c.tag_clan, c.logo_url,
                    c.nombre_lider, c.telefono_lider, c.nombre_colider1, c.telefono_colider1,
                    c.creado_en,
                    COALESCE(SUM(m.oro),0)::int AS oro,
                    COALESCE(SUM(m.plata),0)::int AS plata,
                    COALESCE(SUM(m.bronce),0)::int AS bronce
             FROM clanes c
             LEFT JOIN medallas m ON m.clan_id = c.id
             WHERE c.usuario_id = $1
             GROUP BY c.id`,
            [req.usuario.id]
        );
        res.json({ clan: resultado.rows[0] || null });
    } catch (err) {
        console.error('Error en GET /api/mi-clan:', err);
        res.status(500).json({ error: 'Error en el servidor' });
    }
});

// ───────── ACTUALIZAR MI CLAN ─────────
app.put('/api/mi-clan', verificarToken, upload.single('logo'), async (req, res) => {
    try {
        const { nombre_clan, tag_clan, nombre_lider, telefono_lider, nombre_colider1, telefono_colider1 } = req.body;

        if (!nombre_clan || !tag_clan || !nombre_lider || !telefono_lider) {
            return res.status(400).json({ error: 'Faltan campos obligatorios' });
        }

        const clanActual = await pool.query(
            'SELECT id, logo_url FROM clanes WHERE usuario_id = $1',
            [req.usuario.id]
        );

        if (clanActual.rows.length === 0) {
            return res.status(404).json({ error: 'No tienes un clan registrado' });
        }

        const clanId = clanActual.rows[0].id;
        const logoActual = clanActual.rows[0].logo_url;
        const logoUrl = req.file ? req.file.path : logoActual;

        const resultado = await pool.query(
            `UPDATE clanes SET
                nombre_clan = $1, tag_clan = $2,
                nombre_lider = $3, telefono_lider = $4,
                nombre_colider1 = $5, telefono_colider1 = $6,
                logo_url = $7
             WHERE id = $8
             RETURNING *`,
            [nombre_clan, tag_clan, nombre_lider, telefono_lider,
             nombre_colider1 || null, telefono_colider1 || null, logoUrl, clanId]
        );

        res.json({ clan: resultado.rows[0] });

    } catch (err) {
        console.error('Error en PUT /api/mi-clan:', err);
        res.status(500).json({ error: 'Error en el servidor' });
    }
});

// ───────── ACTUALIZAR MEDALLAS DE UN CLAN EN UNA SALA (solo admin) ─────────
app.patch('/api/clanes/:id/medallas/:sala', verificarToken, verificarAdmin, async (req, res) => {
    try {
        const { id, sala } = req.params;
        const { oro, plata, bronce } = req.body;

        const oroNum = parseInt(oro, 10) || 0;
        const plataNum = parseInt(plata, 10) || 0;
        const bronceNum = parseInt(bronce, 10) || 0;

        const resultado = await pool.query(
            `INSERT INTO medallas (clan_id, sala, oro, plata, bronce)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (clan_id, sala)
             DO UPDATE SET oro = $3, plata = $4, bronce = $5
             RETURNING *`,
            [id, sala, oroNum, plataNum, bronceNum]
        );

        res.json({ medalla: resultado.rows[0] });

    } catch (err) {
        console.error('Error en PATCH /api/clanes/:id/medallas/:sala:', err);
        res.status(500).json({ error: 'Error en el servidor' });
    }
});

// ───────── BORRAR CLAN (solo admin) ─────────
app.delete('/api/clanes/:id', verificarToken, verificarAdmin, async (req, res) => {
    try {
        const { id } = req.params;
        const resultado = await pool.query(
            'DELETE FROM clanes WHERE id = $1 RETURNING id, nombre_clan',
            [id]
        );
        if (resultado.rows.length === 0) {
            return res.status(404).json({ error: 'Clan no encontrado' });
        }
        res.json({ mensaje: `Clan "${resultado.rows[0].nombre_clan}" eliminado` });
    } catch (err) {
        console.error('Error en DELETE /api/clanes/:id:', err);
        res.status(500).json({ error: 'Error en el servidor' });
    }
});
// ───────── Ruta de prueba ─────────
app.get('/', (req, res) => {
    res.send('Servidor de El Continental funcionando ✅');
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
    console.log(`Servidor corriendo en http://localhost:${PORT}`);
});