const crypto = require('crypto');
const { WebhookGuardError } = require('./errors');

function verify(request, publicKey, options = {}) {
  const { tolerance = 300, isNonceUsed = () => false } = options;

  if (!request || typeof request !== 'object' || !request.headers || typeof request.body === 'undefined') {
    throw new WebhookGuardError('Request object is missing or invalid.', 'INVALID_PAYLOAD');
  }

  const signature = request.headers['x-webhookguard-signature'];
  const timestampHeader = request.headers['x-webhookguard-timestamp'];
  const nonce = request.headers['x-webhookguard-nonce'];

  if (!signature || !timestampHeader || !nonce) {
    throw new WebhookGuardError('Missing one or more required headers: x-webhookguard-signature, x-webhookguard-timestamp, x-webhookguard-nonce.', 'INVALID_PAYLOAD');
  }

  const timestamp = parseInt(timestampHeader, 10);
  if (isNaN(timestamp)) {
    throw new WebhookGuardError('Invalid timestamp format.', 'TIMESTAMP_EXPIRED');
  }

  const now = Math.floor(Date.now() / 1000);
  if (Math.abs(now - timestamp) > tolerance) {
    throw new WebhookGuardError('Timestamp is outside the tolerance window.', 'TIMESTAMP_EXPIRED');
  }

  if (isNonceUsed(nonce, timestamp)) {
    throw new WebhookGuardError('Nonce has already been processed.', 'NONCE_REPLAYED');
  }

  const signingString = `${timestamp}.${nonce}.${request.body}`;

  const verifier = crypto.createVerify('RSA-SHA256');
  verifier.update(signingString);
  verifier.end();

  const isValid = verifier.verify({
    key: publicKey,
    padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
    saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST
  }, signature, 'base64');

  if (!isValid) {
    throw new WebhookGuardError('Signature does not match the expected value.', 'INVALID_SIGNATURE');
  }

  return true;
}

module.exports = { verify };
