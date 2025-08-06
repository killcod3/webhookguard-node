const crypto = require('crypto');
const { generateNonce } = require('./utils');
const { WebhookGuardError } = require('./errors');

function generate(requestBody = '', privateKey) {
  if (typeof requestBody !== 'string') {
    throw new WebhookGuardError('requestBody must be a string.', 'TYPE_ERROR');
  }

  const timestamp = Math.floor(Date.now() / 1000);
  const nonce = generateNonce();
  const signingString = `${timestamp}.${nonce}.${requestBody}`;

  const signer = crypto.createSign('RSA-SHA256');
  signer.update(signingString);
  signer.end();

  const signature = signer.sign({
    key: privateKey,
    padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
    saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST
  }, 'base64');

  return {
    'x-webhookguard-timestamp': timestamp.toString(),
    'x-webhookguard-nonce': nonce,
    'x-webhookguard-signature': signature,
  };
}

module.exports = { generate };
