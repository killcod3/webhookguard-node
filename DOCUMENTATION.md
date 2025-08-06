# **WebhookGuard \- Full Technical Documentation**

This document provides a comprehensive guide to using the webhookguard library for Node.js, including detailed examples, API references, and security best practices.

## **Node.js Documentation**

### **Usage Examples**

#### **1\. Sender (Webhook Provider)**

On your server that sends webhooks, use the generate function to create the necessary security headers.
``` JavaScript

// sender.js  
const { generate } = require('webhookguard');  
const fs = require('fs');  
const http = require('http');

// Load your private key securely (e.g., from a file or environment variable)  
const privateKey = fs.readFileSync('private_key.pem', 'utf8');

// The raw body of your webhook request  
const requestBody = JSON.stringify({ event: 'payment.succeeded', data: { amount: 1000 } });

// Generate the security headers  
const webhookHeaders = generate(requestBody, privateKey);

console.log('Generated Headers:', webhookHeaders);

// Example: Send the request using the generated headers  
const options = {  
  hostname: 'localhost',  
  port: 8080, // Port of the receiver's server  
  path: '/webhook',  
  method: 'POST',  
  headers: {  
    ...webhookHeaders, // Spread the WebhookGuard headers  
    'Content-Type': 'application/json',  
    'Content-Length': Buffer.byteLength(requestBody),  
  }  
};

const req = http.request(options, res =\> {  
  console.log(`STATUS: ${res.statusCode}`);  
});

req.on('error', e =\> {  
  console.error(`Problem with request: ${e.message}`);  
});

req.write(requestBody);  
req.end();
```

#### **2\. Receiver (Webhook Consumer)**

On your server that receives webhooks, use the verify function inside a try...catch block.

``` JavaScript

// receiver.js  
const { verify, WebhookGuardError } = require('webhookguard');  
const fs = require('fs');  
const http = require('http');

// Load the sender's public key  
const publicKey = fs.readFileSync('public_key.pem', 'utf8');

// ⚠️ IMPORTANT: Implement a persistent nonce store for production\!  
const nonceStore = new Set();  
function isNonceUsed(nonce, timestamp) {  
  if (nonceStore.has(nonce)) {  
    return true; // This nonce is a replay  
  }  
  // Add nonce to store and implement logic to evict old nonces  
  nonceStore.add(nonce);  
  return false;  
}

const server = http.createServer((req, res) =\> {  
  if (req.url === '/webhook' && req.method === 'POST') {  
    let body = '';  
    req.on('data', chunk =\> { body \+= chunk.toString(); });  
    req.on('end', () =\> {  
      try {  
        // The request object must have `headers` and `body` properties  
        const requestObject = { headers: req.headers, body };

        // Verify the request  
        const isValid = verify(requestObject, publicKey, { isNonceUsed });  
          
        if (isValid) {  
          console.log('✅ Webhook verified successfully\!');  
          res.writeHead(200, { 'Content-Type': 'text/plain' });  
          res.end('Webhook verified successfully\!');  
        }  
      } catch (error) {  
        if (error instanceof WebhookGuardError) {  
          // Handle specific verification errors  
          console.error(`❌ Webhook verification failed: ${error.message} (Reason: ${error.reason})`);  
          res.writeHead(400, { 'Content-Type': 'text/plain' });  
          res.end(`Webhook Error: ${error.message}`);  
        } else {  
          // Handle other unexpected errors  
          console.error('An internal server error occurred:', error);  
          res.writeHead(500, { 'Content-Type': 'text/plain' });  
          res.end('Internal Server Error');  
        }  
      }  
    });  
  } else {  
    res.writeHead(404).end();  
  }  
});

server.listen(8080, () =\> {  
  console.log('Receiver server listening on http://localhost:8080');  
});

```

### **API Reference (Node.js)**

#### **generate(requestBody, privateKey)**

* requestBody \<string\>: The raw request body. Can be an empty string.  
* privateKey \<string\>: The RSA private key in PEM format.  
* **Returns** \<Object\>: An object containing the headers x-webhookguard-timestamp, x-webhookguard-nonce, and x-webhookguard-signature.

#### **verify(request, publicKey, \[options\])**

* request \<Object\>: An object with headers and body properties.  
* publicKey \<string\>: The RSA public key in PEM format.  
* options \<Object\> (optional):  
  * tolerance \<number\>: Allowed time difference in seconds. **Default:** 300\.  
  * isNonceUsed \<Function\>: A function (nonce, timestamp) =\> boolean that checks if a nonce has been used. **Default:** A function that always returns false.  
* **Returns** \<boolean\>: true if the signature is valid.  
* **Throws** \<WebhookGuardError\>: If verification fails for any reason.

## **Shared Security Considerations**

#### **Error Handling**

The verify function throws/raises a WebhookGuardError when verification fails. You can inspect the reason property/attribute to understand the cause.

| Reason | Description |
| :---- | :---- |
| INVALID_PAYLOAD | A required x-webhookguard-\* header is missing or malformed. |
| TIMESTAMP_EXPIRED | The webhook's timestamp is outside the allowed tolerance window. |
| NONCE_REPLAYED | The nonce has already been processed (potential replay attack). |
| INVALID_SIGNATURE | The signature does not match the expected value (message may be forged). |

#### **Nonce Store**

A nonce is a "number used once". To prevent replay attacks, you **must** store the nonces you've already processed. The examples use an in-memory Set/set, which is **not suitable for production**. In a real application, use a persistent, shared store like **Redis** or a database. You should also implement a cleanup mechanism to evict nonces that are older than your timestamp tolerance to prevent the store from growing indefinitely.

#### **Canonicalizing JSON in requestBody**

If the requestBody you are sending is itself a JSON object, you are responsible for ensuring it is stringified consistently before being passed to the generate function. An attacker could reorder keys in a JSON object, which would change the string representation and invalidate the signature.