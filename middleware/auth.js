const jwt = require('jsonwebtoken');

function verificarToken(req, res, next) {
    const header = req.headers['authorization'];
    const token = header && header.split(' ')[1]; // "Bearer <token>"

    if (!token) {
        return res.status(401).json({ error: 'No autorizado, falta token' });
    }

    jwt.verify(token, process.env.JWT_SECRET, (err, decoded) => {
        if (err) {
            return res.status(403).json({ error: 'Token inválido o expirado' });
        }
        req.usuario = decoded;
        next();
    });
}

module.exports = verificarToken;