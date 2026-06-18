import express from 'express';
import pool from './conexion.bd.mjs';
import cookieParser from 'cookie-parser';
import bcrypt from 'bcryptjs';
import {nanoid} from 'nanoid';

const PUERTO = 3000;

const app = express();

app.use(express.json()) 
app.use(express.urlencoded({extended:true})) 
app.use(cookieParser());

const verificarSesion = (req, res, next) => {
    if (req.cookies && req.cookies.sesion_id) {
        next(); //=> Si tiene datos en los cookies, pase nomás
    } else {
        return res.status(401).redirect('/login'); //=> Si no tiene, chauuu
    }
};
//ADMIN CRUD
app.use('/admin', verificarSesion, express.static('./fronts/front-admin')) 
//LOGIN
app.use('/login', express.static('./fronts/front-login'))

//AUTENTICAR

app.post('/autenticacion', async (req, res) => {
    const { usuario, pass } = req.body;

    if (!usuario || !pass) {
        return res.status(400).json({
            mensaje: 'Datos incompletos'
        });
    }

    try {
        const resultado = await pool.query(
            'SELECT * FROM usuarios WHERE username = $1',
            [usuario]
        );

        if (resultado.rowCount === 0) {
            return res.status(401).json({ mensaje: 'Usuario o contraseña incorrectos' });
        }

        const usuarioDb = resultado.rows[0];

        const loginCorrecto = await bcrypt.compare(pass, usuarioDb.password_hash);

        if (loginCorrecto) {
            const idSesion = nanoid();

            res.cookie('sesion_id', idSesion, { httpOnly: true });

            return res.json({
                mensaje: `Bienvenido de nuevo, ${usuario}`,
                token_sesion: idSesion 
            });
        } else {
            return res.status(401).json({
                mensaje: 'Usuario o contraseña incorrectos'
            });
        }

    } catch (error) {
        console.error(error);
        return res.status(500).json({ mensaje: 'Error en el servidor' });
    }
});

app.post('/registrar', async (req,res)=>{
    console.log(req.body)
    const{usuario, pass} = req.body 

    //  2 - Control
    if (!usuario || !pass){
        return res.status(400).json({
            mensaje:'Datos incompletos'
        })
    }

    const salt = await bcrypt.genSalt(10); 
    const hash = await bcrypt.hash(pass, salt); 
    console.log(hash)
  

    const resultado = await pool.query(`
        INSERT INTO usuarios 
            (username, password_hash)
        VALUES 
            ($1, $2)
        RETURNING
            id, username
        `,
        [
            usuario,
            hash
        ])

    if (resultado.rowCount > 0){ 
        return res.json({
        mensaje:`El usuario: ${usuario} ha sido registrado`
    })
    }
    else{
        return res.json({
            mensaje:'Error'
        })
    }
    
})

app.listen(PUERTO, () => {
    console.log(`Servidor escuchando en el puerto ${PUERTO}`);
});