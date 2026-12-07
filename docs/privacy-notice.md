# IPVerity Privacy Notice

_Last updated: 7 December 2026_

## 1. Data stored on your computer
IPVerity stores scan history, reports, preferences, and support chat history locally on the computer where the application runs. The application does not automatically synchronize local scan history between installations. Protect your Windows account and back up local data if needed.

## 2. Online lookups and third-party providers
When you perform an online lookup or scan, the relevant public IP address or proxy exit IP may be sent to the selected intelligence provider(s) to obtain results. Optional providers are controlled by the settings and keys you configure. Each provider has its own data handling practices. Do not submit private or confidential indicators to a provider unless you are authorized and accept its terms.

## 3. Online AI support chat
IPVerity Support is an online assistant. When you send a support message, the latest 12 messages in the current conversation (up to the service's message limits) are sent over HTTPS to the IPVerity private service and Cloudflare Workers AI to generate a reply. The private service authenticates the enrolled device and applies rate limits. The chat is also saved locally so it can appear in the ticket history. The online AI endpoint does not write chat messages to the service database as part of inference. Cloudflare processes the submitted text under its own service terms and privacy practices. If the online service or internet connection is unavailable, the app displays a connection error and does not use a local/offline answer fallback.

Do not enter passwords, API keys, proxy credentials, device tokens, or other secrets in support chat. The service attempts to redact common credential patterns before inference, but this is not a guarantee that every secret will be detected. Redact secrets from screenshots and diagnostic logs before sharing them.

## 4. Support ticket email
When any support ticket closes (whether AI-resolved, customer-closed, inactive, or escalated), the saved customer name, Gmail address, phone/WhatsApp number, installation reference, ticket number, timestamps, close reason, and complete ticket transcript are sent to the private service and emailed to cypherXSamii@gmail.com. The transcript is also retained in the local support history on that PC. Email delivery may be delayed if the private service or mail provider is unavailable; the app queues the transcript for retry.

## 5. Device and service authorization
Shared services use a randomly generated installation/device token to authorize an enrolled desktop installation. This token is not a personal account login. The private service may process the token, request metadata, and source IP address for authentication, abuse prevention, and rate limiting. It does not need the user's local scan-history database.

## 6. Security
Provider credentials are intended to be stored in Windows Credential Manager or private server environment secrets, not in the public desktop package. Use a secured Windows account and keep the application updated.

## 7. Retention and deletion
Local records remain on the computer until the user clears them, removes the application data, or the storage device is reset or fails. Email copies delivered to the support mailbox may remain in that mailbox until its owner deletes them. Contact the support team to request deletion of support-email copies where reasonably possible. Cloudflare's handling and retention of inference requests are governed by Cloudflare's applicable terms and privacy documentation.

## 8. Contact
WhatsApp: +923393817860  
Email: cypherXSamii@gmail.com
