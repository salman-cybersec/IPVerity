# IPVerity Support Policy

## Support requests

- Users can submit support requests from within IPVerity.
- Provide only the contact details needed for a response.
- A support request may include its ticket number, timestamps, selected close reason, and conversation transcript so the issue can be understood.
- Support information is used to review and respond to the request.
- Review the in-app Privacy Policy and Terms before using Support.
- Do not include passwords, activation keys, API credentials, or other confidential secrets in a support message.

## Ticket handling

- Support conversations remain available in the app's support history where supported.
- A ticket may be closed after it has been resolved or when the user chooses to close it.
- If a support message cannot be delivered, the app may retain it for a later retry.


## Support transcript email

- When a user closes a support ticket and has accepted the in-app Privacy Policy and Terms, the complete transcript is emailed only to the IPVerity owner support inbox at `cypherxsamii@gmail.com`.
- The message is sent through `ipverityofficial@gmail.com`.
- The customer's entered Gmail address is included as the Reply-To address only; it is not an email recipient and does not receive a copy.
- The Cloudflare Worker requires the `IPVERITY_SMTP_USERNAME` secret to be `ipverityofficial@gmail.com` and the `IPVERITY_SMTP_APP_PASSWORD` secret to contain that account's Gmail App Password. The destination inbox is fixed in the Worker.
