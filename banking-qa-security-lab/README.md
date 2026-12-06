# Banking QA Security Lab (local training app)

A fictional, local-only banking portal for QA practice. It uses Node.js built-in modules only; no npm packages, external accounts, or third-party services are required.

## Requirements
- Node.js 18 or later

## Start
1. Extract this ZIP to a folder, e.g. `D:\course\banking-qa-security-lab`.
2. Open PowerShell in that folder.
3. Run:

   ```powershell
   node server.js
   ```

   ELI5: Starts the local training website and its mock APIs; use it when you want to practise browser and API testing.

4. Open `http://127.0.0.1:4174` in Chrome.

To stop the app, press `Ctrl+C` in the terminal.
ELI5: Stops the local website server.

## Demo accounts
- Customer Alex: `alex` / `DemoPass123!`
- Customer Jordan: `jordan` / `DemoPass123!`
- Admin: `qaadmin` / `AdminPass123!`

All data is fictional. Never use personal or real banking credentials.

## Included QA practice areas
- Password input masking and show/hide toggle
- Login success and invalid-login handling
- Temporary lockout after repeated failed logins
- HttpOnly and SameSite session cookie inspection
- Role-based access to admin audit endpoint
- Masked account and card values in the normal customer API
- Intentionally unsafe training endpoint that returns extra customer fields
- Encrypted local customer-data file (`data/customers.enc.json`)
- Password hashing using Node.js scrypt
- Transfer input validation and balance checks
- Audit event review

## Important limitations
- This is a QA training simulation, not a bank, payment processor, or production-grade security product.
- The server listens only on `127.0.0.1` (your own computer).
- The "unsafe" API endpoint is deliberately vulnerable and exists only to practise finding excessive data exposure with dummy data.
- The encryption key is a fixed training key in source code so the exercise is reproducible. This is NOT a production key-management pattern.
- The app uses HTTP on localhost, not HTTPS. You can practise identifying that limitation; do not treat it as an example of secure transport.
- The demo transfer is not connected to any payment network.
- No real card numbers, real accounts, or personal data should be entered.

## Reset training data
Stop the server, delete `data/customers.enc.json`, and restart the app. The demo data will be recreated.
