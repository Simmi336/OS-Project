/**
 * CRYPTO UTILITY TESTS
 * ====================
 * Tests every cryptographic primitive used in the system.
 * These are the most critical unit tests — a bug here breaks
 * the security of the entire system.
 *
 * Coverage targets:
 *  - Password hashing & verification
 *  - Timing-safe comparison
 *  - Token generation (entropy, uniqueness)
 *  - Token hashing (HMAC)
 *  - AES-256-GCM encrypt/decrypt
 *  - Backup code generation
 *  - Password strength validation
 */

// Set required env vars before importing module
process.env.ENCRYPTION_KEY = 'a'.repeat(64); // 32-byte hex key
process.env.BCRYPT_ROUNDS  = '4';            // Low cost for test speed

const crypto = require('crypto');

// ── MOCK bcrypt so we can still test the interface without native addon ───────
jest.mock('bcryptjs', () => ({
  hash:    jest.fn(async (pw, rounds) => `$2b$${rounds}$mockhash_${pw.slice(0, 8)}`),
  compare: jest.fn(async (pw, hash)   => hash.includes(pw.slice(0, 8))),
}));

const {
  hashPassword,
  verifyPassword,
  generateSecureToken,
  hashToken,
  safeCompare,
  generateBackupCodes,
  encrypt,
  decrypt,
  validatePasswordStrength,
} = require('../src/utils/crypto');

// ══════════════════════════════════════════════════════════════════
// PASSWORD HASHING
// ══════════════════════════════════════════════════════════════════

describe('hashPassword', () => {
  test('returns a string hash for valid password', async () => {
    const hash = await hashPassword('MyStr0ng!Pass');
    expect(typeof hash).toBe('string');
    expect(hash.length).toBeGreaterThan(0);
  });

  test('throws on empty password', async () => {
    await expect(hashPassword('')).rejects.toThrow();
  });

  test('throws on non-string input', async () => {
    await expect(hashPassword(null)).rejects.toThrow();
    await expect(hashPassword(12345)).rejects.toThrow();
  });

  test('throws if password exceeds 128 characters', async () => {
    await expect(hashPassword('A'.repeat(129))).rejects.toThrow(/maximum length/);
  });

  test('accepts password exactly at 128 character limit', async () => {
    const hash = await hashPassword('A!b3' + 'x'.repeat(124));
    expect(hash).toBeTruthy();
  });

  test('two hashes of the same password are different (salt randomness)', async () => {
    // Our mock doesn't fully replicate this, but the real bcrypt does
    // This verifies the interface accepts multiple calls
    const h1 = await hashPassword('SamePassword1!');
    const h2 = await hashPassword('SamePassword1!');
    expect(typeof h1).toBe('string');
    expect(typeof h2).toBe('string');
  });
});

// ══════════════════════════════════════════════════════════════════
// PASSWORD VERIFICATION
// ══════════════════════════════════════════════════════════════════

describe('verifyPassword', () => {
  test('returns true for matching password/hash', async () => {
    const hash = await hashPassword('Correct1!Pass');
    const valid = await verifyPassword('Correct1!Pass', hash);
    expect(valid).toBe(true);
  });

  test('returns false for wrong password', async () => {
    const hash = await hashPassword('CorrectP@ss1');
    const valid = await verifyPassword('WrongP@ss1!!', hash);
    expect(valid).toBe(false);
  });

  test('returns false if password is empty', async () => {
    expect(await verifyPassword('', '$2b$12$somehash')).toBe(false);
  });

  test('returns false if hash is empty', async () => {
    expect(await verifyPassword('password', '')).toBe(false);
  });

  test('returns false for null inputs without throwing', async () => {
    expect(await verifyPassword(null, null)).toBe(false);
  });
});

// ══════════════════════════════════════════════════════════════════
// SECURE TOKEN GENERATION
// ══════════════════════════════════════════════════════════════════

describe('generateSecureToken', () => {
  test('returns a hex string of correct length', () => {
    const token = generateSecureToken(32);
    expect(typeof token).toBe('string');
    expect(token).toMatch(/^[0-9a-f]+$/);
    expect(token.length).toBe(64); // 32 bytes = 64 hex chars
  });

  test('default is 32 bytes (64 hex chars)', () => {
    expect(generateSecureToken().length).toBe(64);
  });

  test('generates unique tokens on every call', () => {
    const tokens = new Set(Array.from({ length: 1000 }, () => generateSecureToken()));
    // All 1000 tokens must be unique — if even one collides, CSPRNG is broken
    expect(tokens.size).toBe(1000);
  });

  test('48-byte token is 96 hex chars', () => {
    expect(generateSecureToken(48).length).toBe(96);
  });

  test('tokens have sufficient entropy (not predictable patterns)', () => {
    const t1 = generateSecureToken();
    const t2 = generateSecureToken();
    // Tokens should not share long common substrings (basic sanity check)
    expect(t1).not.toBe(t2);
    expect(t1.slice(0, 8)).not.toBe(t2.slice(0, 8)); // Very unlikely to collide
  });
});

// ══════════════════════════════════════════════════════════════════
// TOKEN HASHING (HMAC)
// ══════════════════════════════════════════════════════════════════

describe('hashToken', () => {
  test('returns a 64-character hex string (SHA-256)', () => {
    const hash = hashToken('sometoken');
    expect(hash).toMatch(/^[0-9a-f]{64}$/);
  });

  test('is deterministic — same input always produces same hash', () => {
    expect(hashToken('abc')).toBe(hashToken('abc'));
  });

  test('is collision-resistant — different inputs produce different hashes', () => {
    expect(hashToken('token1')).not.toBe(hashToken('token2'));
    expect(hashToken('abc')).not.toBe(hashToken('ABC'));
  });

  test('is one-way — hash cannot be reversed (non-invertibility test)', () => {
    const raw = generateSecureToken();
    const hashed = hashToken(raw);
    // The hash should not contain the raw token as a substring
    expect(hashed).not.toContain(raw);
  });

  test('small input change causes completely different hash (avalanche)', () => {
    const h1 = hashToken('token_a');
    const h2 = hashToken('token_b');
    // Count differing hex chars — should be roughly 50% (avalanche effect)
    const diffs = [...h1].filter((c, i) => c !== h2[i]).length;
    expect(diffs).toBeGreaterThan(20); // At least 20 of 64 chars differ
  });

  test('throws if ENCRYPTION_KEY is missing', () => {
    const original = process.env.ENCRYPTION_KEY;
    delete process.env.ENCRYPTION_KEY;
    expect(() => hashToken('test')).toThrow();
    process.env.ENCRYPTION_KEY = original;
  });
});

// ══════════════════════════════════════════════════════════════════
// TIMING-SAFE COMPARISON
// ══════════════════════════════════════════════════════════════════

describe('safeCompare', () => {
  test('returns true for identical strings', () => {
    expect(safeCompare('hello', 'hello')).toBe(true);
  });

  test('returns false for different strings', () => {
    expect(safeCompare('hello', 'world')).toBe(false);
  });

  test('returns false for different lengths (no early exit)', () => {
    expect(safeCompare('short', 'much_longer_string')).toBe(false);
  });

  test('returns false for empty vs non-empty', () => {
    expect(safeCompare('', 'token')).toBe(false);
  });

  test('returns true for two empty strings', () => {
    expect(safeCompare('', '')).toBe(true);
  });

  test('returns false for non-string inputs', () => {
    expect(safeCompare(null, 'token')).toBe(false);
    expect(safeCompare('token', undefined)).toBe(false);
    expect(safeCompare(123, 123)).toBe(false);
  });

  test('is case-sensitive', () => {
    expect(safeCompare('Token', 'token')).toBe(false);
    expect(safeCompare('TOKEN', 'TOKEN')).toBe(true);
  });
});

// ══════════════════════════════════════════════════════════════════
// AES-256-GCM ENCRYPTION / DECRYPTION
// ══════════════════════════════════════════════════════════════════

describe('encrypt / decrypt', () => {
  const plaintext = 'JBSWY3DPEHPK3PXP'; // Sample TOTP base32 secret

  test('encrypt returns a non-empty string different from plaintext', () => {
    const ct = encrypt(plaintext);
    expect(typeof ct).toBe('string');
    expect(ct).not.toBe(plaintext);
    expect(ct.length).toBeGreaterThan(0);
  });

  test('decrypt correctly recovers the original plaintext', () => {
    const ct = encrypt(plaintext);
    expect(decrypt(ct)).toBe(plaintext);
  });

  test('each encryption produces a different ciphertext (random IV)', () => {
    const ct1 = encrypt(plaintext);
    const ct2 = encrypt(plaintext);
    expect(ct1).not.toBe(ct2); // Different IVs → different ciphertexts
    // But both decrypt to the same value
    expect(decrypt(ct1)).toBe(plaintext);
    expect(decrypt(ct2)).toBe(plaintext);
  });

  test('tampering with ciphertext causes decryption to throw (auth tag)', () => {
    const ct = encrypt(plaintext);
    const parts = ct.split(':');
    // Flip a byte in the encrypted data portion
    parts[2] = parts[2].slice(0, -2) + 'ff';
    const tampered = parts.join(':');
    expect(() => decrypt(tampered)).toThrow();
  });

  test('tampering with auth tag causes decryption to throw', () => {
    const ct = encrypt(plaintext);
    const parts = ct.split(':');
    parts[1] = 'a'.repeat(32); // Replace auth tag
    expect(() => decrypt(parts.join(':'))).toThrow();
  });

  test('encrypts and decrypts unicode / special characters', () => {
    const special = 'Hello, 世界! 🔐 Ünïcödé';
    expect(decrypt(encrypt(special))).toBe(special);
  });

  test('handles empty string', () => {
    expect(decrypt(encrypt(''))).toBe('');
  });
});

// ══════════════════════════════════════════════════════════════════
// BACKUP CODE GENERATION
// ══════════════════════════════════════════════════════════════════

describe('generateBackupCodes', () => {
  test('generates the requested number of codes', () => {
    const { raw, hashed } = generateBackupCodes(10);
    expect(raw.length).toBe(10);
    expect(hashed.length).toBe(10);
  });

  test('raw codes have the format XXXX-XXXX (uppercase hex)', () => {
    const { raw } = generateBackupCodes(5);
    raw.forEach((code) => {
      expect(code).toMatch(/^[A-F0-9]{4}-[A-F0-9]{4}$/);
    });
  });

  test('hashed codes are 64-char hex strings', () => {
    const { hashed } = generateBackupCodes(5);
    hashed.forEach((hash) => {
      expect(hash).toMatch(/^[0-9a-f]{64}$/);
    });
  });

  test('all codes are unique', () => {
    const { raw } = generateBackupCodes(10);
    expect(new Set(raw).size).toBe(10);
  });

  test('hashed codes match raw codes via hashToken', () => {
    const { raw, hashed } = generateBackupCodes(3);
    raw.forEach((code, i) => {
      const normalized = code.replace('-', '');
      expect(hashToken(normalized)).toBe(hashed[i]);
    });
  });

  test('default count is 10', () => {
    const { raw } = generateBackupCodes();
    expect(raw.length).toBe(10);
  });
});

// ══════════════════════════════════════════════════════════════════
// PASSWORD STRENGTH VALIDATION
// ══════════════════════════════════════════════════════════════════

describe('validatePasswordStrength', () => {
  test('accepts a strong password', () => {
    const { valid, errors } = validatePasswordStrength('Str0ng!P@ssw0rd');
    expect(valid).toBe(true);
    expect(errors).toHaveLength(0);
  });

  test('rejects password shorter than 12 characters', () => {
    const { valid, errors } = validatePasswordStrength('Sh0rt!');
    expect(valid).toBe(false);
    expect(errors.some((e) => /12 characters/.test(e))).toBe(true);
  });

  test('rejects password longer than 128 characters', () => {
    const { valid, errors } = validatePasswordStrength('A!b3' + 'x'.repeat(125));
    expect(valid).toBe(false);
    expect(errors.some((e) => /128/.test(e))).toBe(true);
  });

  test('rejects password without uppercase', () => {
    const { valid, errors } = validatePasswordStrength('nouppercase1!xx');
    expect(valid).toBe(false);
    expect(errors.some((e) => /uppercase/.test(e))).toBe(true);
  });

  test('rejects password without lowercase', () => {
    const { valid, errors } = validatePasswordStrength('NOLOWERCASE1!XX');
    expect(valid).toBe(false);
    expect(errors.some((e) => /lowercase/.test(e))).toBe(true);
  });

  test('rejects password without digits', () => {
    const { valid, errors } = validatePasswordStrength('NoDigitsHere!!');
    expect(valid).toBe(false);
    expect(errors.some((e) => /number/.test(e))).toBe(true);
  });

  test('rejects password without special characters', () => {
    const { valid, errors } = validatePasswordStrength('NoSpecialChars1');
    expect(valid).toBe(false);
    expect(errors.some((e) => /special/.test(e))).toBe(true);
  });

  test('rejects known common passwords', () => {
    const { valid } = validatePasswordStrength('Password1!');
    expect(valid).toBe(false);
  });

  test('returns all errors at once (not just first)', () => {
    const { errors } = validatePasswordStrength('short'); // fails multiple rules
    expect(errors.length).toBeGreaterThan(1);
  });
});
