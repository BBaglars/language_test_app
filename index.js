const {Client} = require('pg');
const express = require('express');
const app = express();
const port = 3000;
const bcrypt = require('bcrypt');
const jwt = require("jsonwebtoken");
const multer = require('multer');
const path = require('path');

// Multer Ayarları (Depo Sorumlusu)
const storage = multer.diskStorage({
    destination: (req, file, cb) => {
        cb(null, 'uploads/'); // Dosyalar buraya kaydedilecek
    },
    filename: (req, file, cb) => {
        // Dosya isminin çakışmaması için tarih ekliyoruz
        // Örn: 17156234_elma.jpg olacak
        const uniqueSuffix = Date.now() + '-' + Math.round(Math.random() * 1E9);
        cb(null, uniqueSuffix + path.extname(file.originalname));
    }
});

const upload = multer({ storage: storage });

// ... app.use(express.json()) ve diğer kodlar aşağıda devam ediyor ...

const client = new Client({
  user: 'postgres',
  host: 'localhost',
  database: 'language_test_app_db',
  password: 'b123b456',
  port: 5432,
}); 

client.connect()
  .then(() => console.log("Connected to database! 🐘"))
  .catch(err => console.error("Connection error:", err));


app.use(express.json());

// Middleware: Token Kontrol Eden Güvenlik Görevlisi
function authenticateToken(req, res, next) {
    // 1. Token genelde Header kısmında 'Bearer <token>' şeklinde gelir.
    const authHeader = req.headers['authorization'];
    
    // 'Bearer' kelimesini atıp sadece token kısmını alıyoruz
    const token = authHeader && authHeader.split(' ')[1];

    // Token yoksa içeri alma (401: Unauthorized)
    if (token == null) return res.status(401).json({ error: "Giriş yapmanız gerekiyor!" });

    // 2. Token geçerli mi diye kontrol et (verify)
    // 'gizli_anahtar' kısmının login'dekiyle AYNI olması şart!
    jwt.verify(token, 'gizli_anahtar', (err, user) => {
        // Token varsa ama süresi dolmuşsa veya sahteyse (403: Forbidden)
        if (err) return res.status(403).json({ error: "Geçersiz Token!" });

        // Her şey tamamsa, kullanıcının bilgisini isteğe ekle
        req.user = user;
        
        // "Devam et" komutu. Bunu demezsen sunucu burada donar.
        next(); 
    });
}

// REGISTER: Yeni kullanıcı kaydet
app.post('/auth/register', async (req, res) => {
    try {
        const { email, password } = req.body;

        // 1. Şifreleme (Hashing)
        // 10: Tuzlama (Salt) miktarıdır. Ne kadar yüksekse o kadar güvenli ama yavaştır. 10 idealdir.
        const hashedPassword = await bcrypt.hash(password, 10);

        // 2. Veritabanına Kayıt
        // Dikkat: 'password' yerine 'hashedPassword' kaydediyoruz!
        const result = await client.query(
            'INSERT INTO users (email, password) VALUES ($1, $2) RETURNING *',
            [email, hashedPassword]
        );

        // 3. Başarılı Cevap
        // Güvenlik: Kullanıcıya şifresini (hashli bile olsa) geri dönmemeliyiz. Sadece ID ve Email.
        res.json({
            message: "Kayıt başarılı!",
            user: { id: result.rows[0].id, email: result.rows[0].email }
        });

    } catch (err) {
        console.error("Hata:", err);
        
        // Eğer aynı mail ile kayıt olmaya çalışırlarsa PostgreSQL '23505' hatası verir.
        if (err.code === '23505') {
            return res.status(400).json({ error: "Bu mail adresi zaten kayıtlı!" });
        }
        
        res.status(500).json({ error: "Sunucu hatası" });
    }
});

// LOGIN: Giriş yap ve Token al
app.post('/auth/login', async (req, res) => {
    try {
        const { email, password } = req.body;

        // 1. Kullanıcıyı bul
        const result = await client.query('SELECT * FROM users WHERE email = $1', [email]);
        const user = result.rows[0];

        // Kullanıcı yoksa hata dön
        if (!user) {
            return res.status(401).json({ error: "Kullanıcı bulunamadı!" });
        }

        // 2. Şifreyi Kontrol Et (Hash vs Düz Metin)
        const isMatch = await bcrypt.compare(password, user.password);
        
        if (!isMatch) {
            return res.status(401).json({ error: "Hatalı şifre!" });
        }

        // 3. Token Üret (İmzalı Kimlik Kartı)
        // 'gizli_anahtar': Bu kelimeyi sadece sunucu bilir. Bunu değiştirip karmaşık bir şey yapabilirsin.
        // expiresIn: '1h' -> Kart 1 saat sonra geçersiz olur.
        const token = jwt.sign(
            { id: user.id, email: user.email }, 
            'gizli_anahtar', 
            { expiresIn: '1h' } 
        );

        // 4. Token'ı kullanıcıya ver
        res.json({
            message: "Giriş başarılı!",
            token: token
        });

    } catch (err) {
        console.error(err);
        res.status(500).json({ error: "Sunucu hatası" });
    }
});

// BU SATIRI EKLE: '/uploads' klasörünü dış dünyaya açıyoruz
app.use('/uploads', express.static('uploads'));

// POST: Yeni kelime ve RESİM ekle
// 'resim': Postman'de dosya yollarken kullanacağın anahtar kelime (Key)
app.post('/words', authenticateToken, upload.single('image'), async (req, res) => {
    try {
        // 1. Gelen metin verilerini al
        const { english, turkish } = req.body;
        
        // 2. Gelen dosya var mı kontrol et
        // Dosya varsa yolunu al, yoksa null olsun
        // (Windows'ta ters slash \ sorunu olmaması için replace yapıyoruz)
        const imagePath = req.file ? req.file.path.replace(/\\/g, "/") : null;

        console.log("Dosya Yolu:", imagePath); // Terminalde görelim

        // 3. Veritabanına kaydet (Artık 3 parametre var)
        const result = await client.query(
            'INSERT INTO words (english, turkish, image_path) VALUES ($1, $2, $3) RETURNING *',
            [english, turkish, imagePath]
        );

        // 4. Cevabı dön
        res.json(result.rows[0]);

    } catch (err) {
        console.error("Hata:", err);
        res.status(500).json({ error: "Veri eklenirken hata oluştu" });
    }
});

app.get('/words', authenticateToken, async (req, res) => {
    try {
        const result = await client.query('SELECT * FROM words');
        res.json(result.rows);
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: "Database error" });
    }
})

app.listen(port, () => {
    console.log(`Example app listening at http://localhost:${port}`);
});


