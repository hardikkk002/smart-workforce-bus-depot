import test from 'node:test';
import assert from 'node:assert/strict';
import bcrypt from 'bcryptjs';

process.env.DATABASE_URL ??= 'postgresql://test:test@localhost:5432/test';
process.env.JWT_SECRET ??= 'test-secret';
const { pool } = await import('../src/db/pool.js');
const { login } = await import('../src/services/authService.js');

// In-memory stand-in for the database that honours COMMIT and ROLLBACK
function fakeDatabase() {
  const saved = { attempts: 0, lockedUntil: null };
  const hash = bcrypt.hashSync('correct-password', 4);
  pool.connect = async () => {
    let pending = { ...saved };
    return {
      release() {},
      async query(sql, values = []) {
        if (sql === 'COMMIT') Object.assign(saved, pending);
        if (sql === 'ROLLBACK') pending = { ...saved };
        if (sql.startsWith('SELECT')) return { rows: [{ user_id: 1, password_hash: hash, role: 'DRIVER', is_active: true, failed_login_attempts: saved.attempts, locked_until: saved.lockedUntil }] };
        if (sql.startsWith('UPDATE users SET failed_login_attempts=$1')) [pending.attempts, pending.lockedUntil] = values;
        return { rows: [], rowCount: 1 };
      }
    };
  };
  return saved;
}

test('account locks after five wrong passwords', async () => {
  const saved = fakeDatabase();
  for (let i = 1; i <= 4; i++) await assert.rejects(login('DRV-001', 'wrong'), { status: 401 });
  assert.equal(saved.attempts, 4);
  await assert.rejects(login('DRV-001', 'wrong'), /locked for 15 minutes/);
  await assert.rejects(login('DRV-001', 'correct-password'), { status: 423 });
});
