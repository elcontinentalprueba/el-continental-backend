function verificarAdmin(req, res, next) {
    if (!req.usuario || !req.usuario.es_admin) {
        return res.status(403).json({ error: 'No tienes permisos de administrador' });
    }
    next();
}

module.exports = verificarAdmin;