const crypto = require('crypto');
const { generate } = require('../lib/generate');
const { verify } = require('../lib/verify');
const { WebhookGuardError } = require('../lib/errors');

describe('verify', () => {
  let privateKey, publicKey;

  beforeAll(() => {
    const keys = crypto.generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });
    privateKey = keys.privateKey;
    publicKey = keys.publicKey;
  });

  test('should return true for a valid signature', () => {
    const requestBody = 'test body';
    const headers = generate(requestBody, privateKey);
    const mockRequest = { headers, body: requestBody };
    expect(verify(mockRequest, publicKey)).toBe(true);
  });

  test('should throw INVALID_SIGNATURE for an invalid signature', () => {
    const requestBody = 'test body';
    const headers = generate(requestBody, privateKey);
    headers['x-webhookguard-signature'] = 'invalidsignature';
    const mockRequest = { headers, body: requestBody };
    expect(() => verify(mockRequest, publicKey)).toThrow('Signature does not match the expected value.');
  });

  test('should throw TIMESTAMP_EXPIRED for an old timestamp', () => {
    const requestBody = 'test body';
    const headers = generate(requestBody, privateKey);
    headers['x-webhookguard-timestamp'] = (Math.floor(Date.now() / 1000) - 400).toString();
    const mockRequest = { headers, body: requestBody };
    expect(() => verify(mockRequest, publicKey, { tolerance: 300 })).toThrow('Timestamp is outside the tolerance window.');
  });

  test('should throw NONCE_REPLAYED for a replayed nonce', () => {
    const requestBody = 'test body';
    const headers = generate(requestBody, privateKey);
    const mockRequest = { headers, body: requestBody };
    const isNonceUsed = jest.fn().mockReturnValue(true);
    expect(() => verify(mockRequest, publicKey, { isNonceUsed })).toThrow('Nonce has already been processed.');
    expect(isNonceUsed).toHaveBeenCalledWith(headers['x-webhookguard-nonce'], parseInt(headers['x-webhookguard-timestamp'], 10));
  });

  test('should throw INVALID_SIGNATURE for a tampered body', () => {
    const requestBody = 'original body';
    const headers = generate(requestBody, privateKey);
    const mockRequest = { headers, body: 'tampered body' };
    expect(() => verify(mockRequest, publicKey)).toThrow('Signature does not match the expected value.');
  });
});
