class WebhookGuardError extends Error {
  constructor(message, reason) {
    super(message);
    this.name = 'WebhookGuardError';
    this.reason = reason;
  }
}

module.exports = { WebhookGuardError };
