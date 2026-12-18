// Netlify Function: adds a subscriber to MailerLite, after screening out bots.
//
// Environment variables (Netlify > Site configuration > Environment variables):
//   MAILERLITE_API_TOKEN   (already set)
//   TURNSTILE_SECRET_KEY   Cloudflare Turnstile secret key. Once set, every request
//                          must carry a valid Turnstile token. Until it is set, the
//                          Turnstile check is skipped and only the other checks run.

const MAILERLITE_GROUP_ID = '188093495547791263';

// Throwaway email services that bots use a lot. Add to this list as you spot more.
const DISPOSABLE_DOMAINS = new Set([
  'mailinator.com', 'guerrillamail.com', 'guerrillamail.net', 'sharklasers.com',
  '10minutemail.com', 'tempmail.com', 'temp-mail.org', 'yopmail.com',
  'trashmail.com', 'getnada.com', 'dispostable.com', 'maildrop.cc',
  'throwawaymail.com', 'fakeinbox.com', 'mintemail.com', 'mohmal.com',
  'emailondeck.com', 'tempail.com', 'tempr.email', 'discard.email'
]);

const json = (statusCode, body) => ({
  statusCode,
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(body)
});

// Bots get the same answer as people, so they can't tell they were caught.
const quietlyIgnore = (reason, email) => {
  console.log(`Blocked signup (${reason}):`, email || '(no email)');
  return json(200, { ok: true });
};

async function verifyTurnstile(token, ip) {
  const secret = process.env.TURNSTILE_SECRET_KEY;
  if (!secret) return true; // Not set up yet: skip this check.
  if (!token) return false;

  const form = new URLSearchParams({ secret, response: token });
  if (ip) form.append('remoteip', ip);

  try {
    const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      body: form
    });
    const data = await res.json();
    return data.success === true;
  } catch (err) {
    console.error('Turnstile check failed:', err);
    return false;
  }
}

exports.handler = async (event) => {
  if (event.httpMethod !== 'POST') {
    return json(405, { error: 'Method not allowed' });
  }

  let payload;
  try {
    payload = JSON.parse(event.body || '{}');
  } catch {
    return json(400, { error: 'Invalid request' });
  }

  const email = String(payload.email || '').trim().toLowerCase();
  const name = String(payload.name || '').trim();
  const website = String(payload.website || '');
  const elapsed = Number(payload.elapsed);
  const token = String(payload.token || '');

  // 1. Basic shape of the email
  if (!email || email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) {
    return json(400, { error: 'Please enter a valid email address.' });
  }

  // 2. Honeypot field filled in, or form sent impossibly fast
  if (website) return quietlyIgnore('honeypot', email);
  if (!Number.isFinite(elapsed) || elapsed < 3000) return quietlyIgnore('too fast', email);

  // 3. Names that are links, very long, or full of symbols
  if (name.length > 80 || /https?:|www\.|\.(com|net|ru|xyz|top)\b|[<>{}]/i.test(name)) {
    return quietlyIgnore('suspicious name', email);
  }

  // 4. Throwaway email domains
  const domain = email.split('@')[1];
  if (DISPOSABLE_DOMAINS.has(domain)) return quietlyIgnore('disposable domain', email);

  // 5. Cloudflare Turnstile (the check that stops most bots)
  const ip = event.headers['x-nf-client-connection-ip'] || event.headers['client-ip'] || '';
  if (!(await verifyTurnstile(token, ip))) {
    return json(403, { error: 'Verification failed. Please refresh the page and try again.' });
  }

  // Passed every check: add to MailerLite
  try {
    const res = await fetch('https://connect.mailerlite.com/api/subscribers', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Accept': 'application/json',
        'Authorization': `Bearer ${process.env.MAILERLITE_API_TOKEN}`
      },
      body: JSON.stringify({
        email,
        fields: { name },
        groups: [MAILERLITE_GROUP_ID]
      })
    });

    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      console.error('MailerLite error:', res.status, data);
      return json(502, { error: 'Could not sign you up right now. Please try again.' });
    }

    return json(200, { ok: true });
  } catch (err) {
    console.error('MailerLite request failed:', err);
    return json(502, { error: 'Could not sign you up right now. Please try again.' });
  }
};
