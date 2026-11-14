# Deploy APEX PKI on Render

## Before deploying
- This is a PKI training/sandbox application. It creates demo certificates and mock CT events. It is not a production certificate authority or a production remediation system.
- The Render deployment uses HTTP Basic login for the entire application. Set strong unique `APP_USERNAME` and `APP_PASSWORD` values.
- Add `GEMINI_API_KEY` as a Render secret. Gemini API usage may incur separate charges. Never put the key in frontend code or commit it to GitHub.
- The Render blueprint provisions a persistent disk at `/var/data` for the SQLite database and sandbox CA material. Keep access restricted; this disk contains private sandbox keys.

## Deploy
1. Create a GitHub repository and upload the contents of this folder to its root.
2. In Render, choose **New + → Blueprint** and connect the GitHub repository.
3. Render reads `render.yaml`. Enter values for `APP_USERNAME`, `APP_PASSWORD`, and `GEMINI_API_KEY` when prompted.
4. Deploy. Wait for the health check to pass, then open the Render URL. Your browser will prompt for the login credentials.

## AI
- Chatbot and Developer Studio use Gemini Flash by default.
- The API key is read from the server environment, never from the browser.
- Ollama remains available for local development only. A local `127.0.0.1` Ollama service on your PC is not reachable from Render.

## Important limitations
- Developer Studio edits files on the running service instance. They do not automatically commit to GitHub and can be lost on a redeploy. Treat it as a guarded prototype, not a persistent cloud IDE. To make updates permanent, update the GitHub repository and redeploy.
- SQLite and the demo CA are stored on the persistent disk. Back up `/var/data` before important changes.
- Live Certbot remediation is not configured by this deployment. The default application is a sandbox; do not connect production certificates or private keys.
- Do not remove authentication or expose the Studio endpoints publicly.
