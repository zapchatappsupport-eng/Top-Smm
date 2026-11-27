const crypto = require('crypto');

function json(res, status, payload) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  return res.end(JSON.stringify(payload));
}

function safeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' ||
      !/^[a-f0-9]{64}$/i.test(a) || !/^[a-f0-9]{64}$/i.test(b)) return false;
  return crypto.timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
}

module.exports = async function handler(req, res) {
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return json(res, 405, { error: 'Method not allowed. Send a POST request.' });
  }

  const token = process.env.TELEGRAM_BOT_TOKEN;
  if (!token) return json(res, 500, { error: 'Server configuration error: TELEGRAM_BOT_TOKEN is missing.' });

  try {
    let body = req.body;
    if (typeof body === 'string') {
      try { body = JSON.parse(body); } catch (_) { return json(res, 400, { error: 'Request body must be valid JSON.' }); }
    }
    if (!body && req.on) {
      const chunks = [];
      for await (const chunk of req) chunks.push(Buffer.from(chunk));
      const raw = Buffer.concat(chunks).toString('utf8');
      try { body = JSON.parse(raw); } catch (_) { return json(res, 400, { error: 'Request body must be valid JSON.' }); }
    }

    const initData = body && body.initData;
    if (typeof initData !== 'string' || !initData || initData.length > 10000)
      return json(res, 400, { error: 'Missing or invalid Telegram initData. Open this page inside your Telegram Mini App.' });

    const params = new URLSearchParams(initData);
    const receivedHash = params.get('hash') || '';
    if (!receivedHash) return json(res, 401, { error: 'Telegram signature is missing. Reopen the Mini App from your bot.' });
    params.delete('hash');
    const checkString = Array.from(params.entries())
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([key, value]) => `${key}=${value}`)
      .join('\n');
    const secret = crypto.createHmac('sha256', 'WebAppData').update(token).digest();
    const calculated = crypto.createHmac('sha256', secret).update(checkString).digest('hex');
    if (!safeEqualHex(receivedHash, calculated)) return json(res, 401, { error: 'Telegram signature verification failed. Check that this bot token belongs to the Mini App bot.' });

    const authDate = Number(params.get('auth_date'));
    const now = Math.floor(Date.now() / 1000);
    if (!Number.isFinite(authDate) || authDate > now + 60 || now - authDate > 86400)
      return json(res, 401, { error: 'Telegram login data expired. Close and reopen the Mini App.' });

    let user;
    try { user = JSON.parse(params.get('user') || 'null'); }
    catch (_) { return json(res, 400, { error: 'Telegram user data is malformed.' }); }
    if (!user || !Number.isSafeInteger(user.id)) return json(res, 400, { error: 'Telegram user information is missing or invalid.' });

    return json(res, 200, { user: {
      id: user.id,
      first_name: user.first_name || '',
      last_name: user.last_name || '',
      username: user.username || '',
      photo_url: user.photo_url || '',
      language_code: user.language_code || ''
    }});
  } catch (err) {
    return json(res, 500, { error: 'Telegram authentication server error.' });
  }
};
