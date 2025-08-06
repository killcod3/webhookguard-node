const crypto = require('crypto');
const { generate } = require('../lib/generate');
const { WebhookGuardError } = require('../lib/errors');

describe('generate', () => {
  let privateKey;

  beforeAll(() => {
    const keys = crypto.generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });
    privateKey = keys.privateKey;
  });

  test('should generate the correct headers', () => {
    const requestBody = JSON.stringify({ a: 1, b: 2 });
    const headers = generate(requestBody, privateKey);

    expect(headers).toHaveProperty('x-webhookguard-timestamp');
    expect(headers).toHaveProperty('x-webhookguard-nonce');
    expect(headers).toHaveProperty('x-webhookguard-signature');
    expect(typeof headers['x-webhookguard-signature']).toBe('string');
  });

  test('should throw TYPE_ERROR for invalid requestBody', () => {
    expect(() => generate(123, privateKey)).toThrow(new WebhookGuardError('requestBody must be a string.', 'TYPE_ERROR'));
  });
});
