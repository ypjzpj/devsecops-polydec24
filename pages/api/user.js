// This file contains intentional security vulnerabilities for testing purposes
// DO NOT use this code in production

import { Client } from 'pg';

export default async function handler(req, res) {
  const userId = req.auth?.userId;

  if (userId == null) {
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

    const query = 'SELECT id FROM users WHERE id = $1';
    const result = await client.query(query, [userId]);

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
