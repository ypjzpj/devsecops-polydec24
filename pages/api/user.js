// This file contains intentional security vulnerabilities for testing purposes
// DO NOT use this code in production

import { createHash } from 'node:crypto';
import { Client } from 'pg';

function readTokenRegistry(raw) {
  try {
    const entries = Object.entries(JSON.parse(raw));

    if (
      entries.length === 0 ||
      entries.some(([digest, id]) =>
        !/^[0-9a-f]{64}$/.test(digest) ||
        typeof id !== 'string' ||
        !/^[1-9][0-9]{0,18}$/.test(id) ||
        BigInt(id) > 9223372036854775807n
      )
    ) {
      return null;
    }

    return new Map(entries);
  } catch {
    return null;
  }
}

function authenticate(authorization, registry) {
  if (typeof authorization !== 'string' || authorization.length !== 50) {
    return null;
  }

  const [scheme, token] = authorization.split(' ');
  if (scheme.toLowerCase() !== 'bearer' || !/^[A-Za-z0-9_-]{43}$/.test(token ?? '')) {
    return null;
  }

  const digest = createHash('sha256').update(token, 'ascii').digest('hex');
  return registry.get(digest) ?? null;
}

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'private, no-store');

  if (req.method !== 'GET') {
    res.setHeader('Allow', 'GET');
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const registry = readTokenRegistry(process.env.USER_API_TOKEN_HASHES);
  if (!registry) {
    return res.status(503).json({ error: 'Authentication unavailable' });
  }

  const userId = authenticate(req.headers.authorization, registry);
  if (userId === null) {
    res.setHeader('WWW-Authenticate', 'Bearer');
    return res.status(401).json({ error: 'Authentication required' });
  }

  const client = new Client({
    host: process.env.DB_HOST,
    database: process.env.DB_NAME,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
  });

  try {
    await client.connect();
    const result = await client.query(
      'SELECT id FROM users WHERE id = $1',
      [userId],
    );

    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'User not found' });
    }

    return res.status(200).json({ user: result.rows[0] });
  } catch {
    return res.status(500).json({ error: 'Database error' });
  } finally {
    await client.end().catch(() => {});
  }
}
