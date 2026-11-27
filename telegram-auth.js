const crypto = require('crypto');

function safeEqualHex(a, b) {
  if (!/^[a-f0-9]{64}$/i.test(a || '') || !/^[a-f0-9]{64}$/i.test(b || '')) return false;
  return crypto.timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
}

module.exports = async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return res.status(405).json({ error: 'Method not allowed.' });
  }

  const botToken = process.env.TELEGRAM_BOT_TOKEN;
  if (!botToken) return res.status(500).json({ error: 'Server is not configured. Set TELEGRAM_BOT_TOKEN.' });

  try {
    const initData = req.body && req.body.initData;
    if (typeof initData !== 'string' || initData.length < 1 || initData.length > 10000) {
      return res.status(400).json({ error: 'Missing or invalid Telegram data.' });
    }

    const params = new URLSearchParams(initData);
    const receivedHash = params.get('hash') || '';
    params.delete('hash');
    const dataCheckString = Array.from(params.entries())
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([key, value]) => `${key}=${value}`)
      .join('\n');

    const secretKey = crypto.createHmac('sha256', 'WebAppData').update(botToken).digest();
    const calculatedHash = crypto.createHmac('sha256', secretKey).update(dataCheckString).digest('hex');
    if (!safeEqualHex(receivedHash, calculatedHash)) {
      return res.status(401).json({ error: 'Telegram account verification failed.' });
    }

    const authDate = Number(params.get('auth_date'));
    const now = Math.floor(Date.now() / 1000);
    if (!Number.isFinite(authDate) || authDate > now + 60 || now - authDate > 86400) {
      return res.status(401).json({ error: 'Telegram login data has expired. Reopen the Mini App.' });
    }

    const rawUser = params.get('user');
    if (!rawUser) return res.status(400).json({ error: 'Telegram user information is missing.' });
    const user = JSON.parse(rawUser);
    if (!user || !Number.isSafeInteger(user.id)) return res.status(400).json({ error: 'Invalid Telegram user.' });

    return res.status(200).json({
      user: {
        id: user.id,
        first_name: user.first_name || '',
        last_name: user.last_name || '',
        username: user.username || '',
        photo_url: user.photo_url || '',
        language_code: user.language_code || ''
      }
    });
  } catch (error) {
    return res.status(400).json({ error: 'Could not verify Telegram login data.' });
  }
};
